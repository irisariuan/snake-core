# End-to-end test of the helper on Windows. Needs an elevated shell and
# a working internet connection. Run: pwsh test/e2e-windows.ps1
#
# It routes the whole machine through the helper for a few minutes.
# A watchdog stops the helper whatever happens; its routes go away with
# its network adapter, so a failure cannot leave the machine without
# network.
$ErrorActionPreference = 'Continue'
Set-Location (Join-Path $PSScriptRoot '..')
$BIN = Join-Path ([IO.Path]::GetTempPath()) ("snake-e2e-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $BIN | Out-Null

go build -o "$BIN\snaked.exe" ./cmd/snaked; if ($LASTEXITCODE) { exit 1 }
# The same, but it takes the test's network for the real one.
go build -ldflags '-X github.com/irisariuan/snake-core/platform.testReal=SnakeTestLan' -o "$BIN\snakedreal.exe" ./cmd/snaked; if ($LASTEXITCODE) { exit 1 }
go build -o "$BIN\e2etool.exe" ./internal/e2etool; if ($LASTEXITCODE) { exit 1 }
go test -c -o "$BIN\ovpnsrv.test.exe" ./ovpnsrv
Copy-Item "$BIN\e2etool.exe" "$BIN\blockedtool.exe"
Copy-Item "$BIN\e2etool.exe" "$BIN\parenttool.exe"
$T = "$BIN\e2etool.exe"

# Wintun: the driver's library, from its makers, checked by its
# signature.
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }
Invoke-WebRequest -Uri 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile "$BIN\wintun.zip"
"wintun zip sha256: " + (Get-FileHash "$BIN\wintun.zip" -Algorithm SHA256).Hash
Expand-Archive "$BIN\wintun.zip" -DestinationPath "$BIN\wintun-zip"
Copy-Item "$BIN\wintun-zip\wintun\bin\$arch\wintun.dll" "$BIN\wintun.dll"
$sig = Get-AuthenticodeSignature "$BIN\wintun.dll"
"wintun.dll signature: $($sig.Status), $($sig.SignerCertificate.Subject)"

$script:fail = 0
function check($what, $got, $want) {
  if ("$got" -eq "$want") { "ok   $what" } else { "FAIL ${what}: got '$got', want '$want'"; $script:fail = 1 }
}
function count($text, $pattern) { @($text | Select-String -Pattern $pattern -AllMatches | ForEach-Object { $_.Matches }).Count }
function routes { @(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -in '0.0.0.0/1', '128.0.0.0/1' }).Count }

check "wintun.dll is signed by its makers" ($sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -match 'WireGuard LLC') $true

"--- system"
(Get-CimInstance Win32_OperatingSystem).Caption + " " + [Environment]::OSVersion.Version
Get-NetRoute -AddressFamily IPv4 -DestinationPrefix 0.0.0.0/0 | Format-Table -AutoSize ifIndex, InterfaceAlias, NextHop, RouteMetric, InterfaceMetric | Out-String -Width 200
Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object ServerAddresses | Format-Table -AutoSize InterfaceAlias, ServerAddresses | Out-String -Width 200

$keys = & $T keys
$SPRIV, $SPUB = $keys[0].Split(' ')
$CPRIV, $CPUB = $keys[1].Split(' ')
# The WireGuard server runs on this machine; only 10.9.0.1, inside the
# tunnel, is reached through it.
# Its WireGuard port is any free one (the 0), which the server names in
# its log. With the fixed port 51820 some runs failed at bind with
# "forbidden by its access permissions" (WSAEACCES). 51820 is in
# Windows' default dynamic port range, 49152 to 65535, and WSAEACCES at
# bind can mean that another program holds the port with exclusive
# access; which program it was on the runner is not known.
$SRV = Start-Process -FilePath $T -ArgumentList 'serve', '127.0.0.1', $SPRIV, $CPUB, '0' -RedirectStandardOutput "$BIN\server.log" -RedirectStandardError "$BIN\server.err" -PassThru -WindowStyle Hidden
foreach ($i in 1..50) { if ((Get-Content "$BIN\server.log" -ErrorAction SilentlyContinue) -match 'ready') { break }; Start-Sleep -Milliseconds 100 }
$m = Get-Content "$BIN\server.log" -ErrorAction SilentlyContinue | Select-String -Pattern '^wireguard-port (\d+)$' | Select-Object -First 1
$WGPORT = if ($m) { $m.Matches[0].Groups[1].Value } else { '' }
check "the test server is ready" ([bool]$WGPORT -and [bool]((Get-Content "$BIN\server.log" -ErrorAction SilentlyContinue) -match 'ready')) $true
"test server: WireGuard on port $WGPORT"

$conf = "[Interface]\nPrivateKey = $CPRIV\nAddress = 10.9.0.2/32\n[Peer]\nPublicKey = $SPUB\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:${WGPORT}\n"
@"
{"version":1,"mode":"isolated",
 "tunnels":[{"id":"home","name":"Home","type":"wireguard","enabled":true,"conf":"$conf"}],
 "policies":[
  {"id":1,"name":"blocked app","enabled":true,"action":"block","apps":["name:blockedtool"]},
  {"id":4,"name":"blocked with children","enabled":true,"action":"block","apps":["children:name:parenttool.exe"]},
  {"id":2,"name":"by address","enabled":true,"tunnels":["home"],"cidrs":["10.9.0.0/24"]},
  {"id":3,"name":"blocked name","enabled":true,"action":"block","domains":["example.org"]}],
 "rule_lists":[]}
"@ | Set-Content -Path "$BIN\client.json" -Encoding ascii

$GH = (Resolve-DnsName github.com -Type A | Where-Object Type -eq 'A' | Select-Object -First 1).IPAddress
"github.com is $GH (before)"
check "before: internet reachable" (& $T connect "${GH}:443") "connected"

$PIPE = '\\.\pipe\snake-e2e'
$SNK = Start-Process -FilePath "$BIN\snaked.exe" -ArgumentList '-config', "$BIN\client.json", '-socket', $PIPE -RedirectStandardOutput "$BIN\snaked.out" -RedirectStandardError "$BIN\snaked.log" -PassThru -WindowStyle Hidden
# Watchdog: whatever happens below, give the network back.
$DOG = Start-Job -ArgumentList $SNK.Id -ScriptBlock { param($id) Start-Sleep 150; Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
function api { & $T api $PIPE @args }
$up = $false
foreach ($i in 1..100) { if (Test-Path $PIPE) { $up = $true; break }; if ($SNK.HasExited) { break }; Start-Sleep -Milliseconds 100 }
# Routing starts at once and the tunnels connect in the background:
# wait until none is still starting.
if ($up) { foreach ($i in 1..300) { $S = api GET /v1/status; if ("$S" -match '"version"' -and "$S" -notmatch '"error":"starting"') { break }; Start-Sleep -Milliseconds 100 } }

if ($up) {
  check "helper started" "yes" "yes"
  $STATUS = api GET /v1/status
  $IF = ($STATUS | ConvertFrom-Json).interface
  "interface: $IF"
  Get-NetAdapter | Format-Table -AutoSize Name, InterfaceDescription, ifIndex, Status | Out-String -Width 200
  check "half routes point at the adapter" @(Get-NetRoute -AddressFamily IPv4 | Where-Object { $_.DestinationPrefix -in '0.0.0.0/1', '128.0.0.0/1' -and $_.InterfaceAlias -eq $IF }).Count 2
  check "the adapter has the resolver address" ((Get-DnsClientServerAddress -InterfaceAlias $IF -AddressFamily IPv4).ServerAddresses -join ',') "198.18.0.2"

  $viaSystem = (Resolve-DnsName github.com -Type A -DnsOnly -ErrorAction SilentlyContinue | Where-Object Type -eq 'A' | Select-Object -First 1).IPAddress
  check "Windows' own lookup through the helper" ([bool]$viaSystem) $true
  check "lookup sent to the adapter's resolver" ([bool](& $T lookup 198.18.0.2 github.com | Select-String -NotMatch ERROR)) $true
  check "direct connection through the helper" (& $T connect "${GH}:443") "connected"
  check "policy address through the tunnel" ((& $T get 10.9.0.1:80) -split ':')[0] "tunnel 10.9.0.2"
  check "blocked app is refused" (count (& "$BIN\blockedtool.exe" connect "${GH}:443") 'ERROR') 1
  # A program started by a program a children: rule names follows the
  # rule, also through a shell in between; started by anything else,
  # the same program is free.
  check "child of a named program is refused" (count (& "$BIN\parenttool.exe" spawn $T connect "${GH}:443") 'ERROR') 1
  check "grandchild is refused too" (count (& "$BIN\parenttool.exe" spawn cmd.exe /c "$T connect ${GH}:443") 'ERROR') 1
  check "the same program alone is not" (& $T connect "${GH}:443") "connected"
  Clear-DnsClientCache
  $EX = (Resolve-DnsName example.org -Type A -DnsOnly -ErrorAction SilentlyContinue | Where-Object Type -eq 'A' | Select-Object -First 1).IPAddress
  check "blocked name still resolves" ([bool]$EX) $true
  check "blocked name is refused" (count (& $T connect "${EX}:80") 'ERROR') 1
  # A program Windows itself ships, found by its path.
  & "$env:SystemRoot\System32\curl.exe" -s -m 8 -o NUL "https://${GH}/" -k 2>&1 | Out-Null
  # The address the helper itself saw in an answer: github.com has
  # several, and the one from before the helper started may be another.
  if ($viaSystem) { & $T connect "${viaSystem}:443" | Out-Null }

  $RECORDS = api GET /v1/records
  $STATUS = api GET /v1/status
  $STATUS
  $recs = $RECORDS | ConvertFrom-Json
  check "lookups were seen by the helper" (($STATUS | ConvertFrom-Json).stats.DNS -gt 0) $true
  check "the helper knew the program" (@($recs | Where-Object { $_.app.path -eq $T }).Count -gt 0) $true
  check "the helper knew the program's parents" (@($recs | Where-Object { $_.app.path -eq $T -and $_.app.parents -match 'parenttool' }).Count -gt 0) $true
  check "the helper knew Windows' curl" (@($recs | Where-Object { $_.app.path -like '*\System32\curl.exe' }).Count -gt 0) $true
  check "the helper knew the name" (@($recs | Where-Object { $_.name -eq 'github.com' }).Count -gt 0) $true
  check "tunnel handshake seen" (count $STATUS 'last_handshake') 1
  "--- records"
  $recs | ForEach-Object { ($_ | ConvertTo-Json -Compress -Depth 5) } | ForEach-Object { $_.Substring(0, [Math]::Min(500, $_.Length)) }
  # Gateway mode: another computer uses this one as its gateway. With
  # no network namespaces on Windows, e2etool lan-device stands in for
  # it: a Wintun adapter "SnakeTestLan" (this computer 10.77.0.1, the
  # device 10.77.0.2 in a userspace stack behind it) and a second
  # network "SnakeTestFar" (10.78.0.1, a server at 10.78.0.2:80) that
  # the device must not reach past the helper.
  "--- gateway mode"
  New-NetFirewallRule -DisplayName 'snake-e2e' -Direction Inbound -Program $T -Action Allow | Out-Null
  $ECHO = Start-Process -FilePath $T -ArgumentList 'echo', '0.0.0.0:8099' -PassThru -WindowStyle Hidden
  $CTL = '127.0.0.1:8098'
  $DEV = Start-Process -FilePath $T -ArgumentList 'lan-device', $CTL, 'SnakeTestLan', '10.77.0.1/24', '10.77.0.2,10.99.0.2,10.77.0.1,203.0.113.9', 'SnakeTestFar', '10.78.0.1/24', '10.78.0.2' -RedirectStandardOutput "$BIN\dev.log" -RedirectStandardError "$BIN\dev.err" -PassThru -WindowStyle Hidden
  foreach ($i in 1..100) { if ((Get-Content "$BIN\dev.log" -ErrorAction SilentlyContinue) -match 'ready') { break }; Start-Sleep -Milliseconds 100 }
  check "gateway: stand-in devices ready" ([bool]((Get-Content "$BIN\dev.log" -ErrorAction SilentlyContinue) -match 'ready')) $true
  Start-Sleep 2 # the adapters' addresses settle
  function dev($what, $arg) { "$(& $T dev $CTL "/${what}?$arg")".Trim() }
  function fwd($alias) { "$((Get-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -ErrorAction SilentlyContinue).Forwarding)" }
  function wfpFilters { netsh wfp show filters file="$BIN\wfp.xml" | Out-Null; count (Get-Content "$BIN\wfp.xml" -Raw) '<name>Snake gateway: ' }
  function gwState { [bool](Get-ItemProperty 'HKLM:\SOFTWARE\Snake\Gateway' -Name State -ErrorAction SilentlyContinue) }
  function gwRunning { foreach ($i in 1..100) { $g = (api GET /v1/status | ConvertFrom-Json).gateway; if ($g.running) { return $g }; Start-Sleep -Milliseconds 100 }; return $g }

  # The OpenVPN server's relay (package ovpnsrv) answers a client
  # outside the local networks by the way it came, while the helper's
  # routes take the answers of a plain socket. The client asks a second
  # address of this computer's there.
  New-NetFirewallRule -DisplayName 'snake-e2e' -Direction Inbound -Program "$BIN\ovpnsrv.test.exe" -Action Allow | Out-Null
  New-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceAlias SnakeTestLan -NextHop 10.77.0.2 -RouteMetric 9000 -PolicyStore ActiveStore | Out-Null
  New-NetIPAddress -InterfaceAlias SnakeTestLan -IPAddress 10.77.0.9 -PrefixLength 24 -PolicyStore ActiveStore | Out-Null
  foreach ($i in 1..100) { if ((Get-NetIPAddress -IPAddress 10.77.0.9 -ErrorAction SilentlyContinue).AddressState -eq 'Preferred') { break }; Start-Sleep -Milliseconds 100 }
  $env:SNAKE_TEST_AWAY = '11940'
  $AWAY = Start-Process -FilePath "$BIN\ovpnsrv.test.exe" -ArgumentList '-test.run', 'TestRelayAway' -RedirectStandardOutput "$BIN\away.log" -PassThru -WindowStyle Hidden
  foreach ($i in 1..50) { if ((Get-Content "$BIN\away.log" -ErrorAction SilentlyContinue) -match 'ready') { break }; Start-Sleep -Milliseconds 100 }
  check "away: the relay answers a client outside the local networks" (dev udp 'to=10.77.0.9:11940&from=203.0.113.9') "answered"
  check "away: a plain socket's answer does not arrive (control)" (count (dev udp 'to=10.77.0.9:11941&from=203.0.113.9') 'ERROR .*timeout') 1
  check "away: only the control's went into the capture" (@(api GET /v1/records | ConvertFrom-Json | Where-Object { "$($_.dst)" -like '203.0.113.9:*' }).Count) 1
  Get-Content "$BIN\away.log"
  Stop-Process -Id $AWAY.Id -Force -ErrorAction SilentlyContinue
  $env:SNAKE_TEST_AWAY = ''
  Remove-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceAlias SnakeTestLan -Confirm:$false
  Remove-NetIPAddress -InterfaceAlias SnakeTestLan -IPAddress 10.77.0.9 -Confirm:$false

  # On the network this computer reaches the Internet by, gateway mode
  # keeps Windows' forwarding off (the helper reads the devices' packets
  # itself, checked further down) and direct connections go on.
  $REAL = (Get-NetRoute -AddressFamily IPv4 -DestinationPrefix 0.0.0.0/0 | Where-Object InterfaceAlias -notlike 'SnakeTest*' | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1).InterfaceAlias
  function fwRule { count (netsh advfirewall firewall show rule name="Snake gateway") '(?m)^LocalIP:.*\b1\.0\.0\.0-' }
  foreach ($i in '', $REAL) {
    @{ on = $false; gateway = @{ on = $true; interface = $i } } | ConvertTo-Json -Compress | Set-Content -Path "$BIN\gw.json" -Encoding ascii
    $r = "$(api PUT /v1/server "@$BIN\gw.json")"; $r
    $g = gwRunning
    check "real network ('$i'): gateway mode runs" "$($g.running) $($g.interface) $($g.error)" "True $REAL "
    check "real network ('$i'): Windows forwards from the adapter only" "$(fwd $REAL) $(fwd $IF)" "Disabled Enabled"
    check "real network ('$i'): this computer reaches the internet" (& $T connect "${GH}:443") "connected"
  }
  check "real network: a firewall rule for other networks' addresses" (fwRule) 1
  Set-NetIPInterface -InterfaceAlias $REAL -AddressFamily IPv4 -Forwarding Enabled
  foreach ($i in 1..100) { if ((fwd $REAL) -eq 'Disabled') { break }; Start-Sleep -Milliseconds 100 }
  check "real network: forwarding switched on by hand goes off again" (fwd $REAL) "Disabled"
  check "real network: and this computer reaches the internet" (& $T connect "${GH}:443") "connected"
  '{"on":false,"gateway":{"on":false}}' | Set-Content -Path "$BIN\gw.json" -Encoding ascii
  api PUT /v1/server "@$BIN\gw.json" | Out-Null
  check "real network: off, nothing is left" "$(fwd $REAL) $(fwd $IF) $(fwRule) $(gwState)" "Disabled Disabled 0 False"
  try {
    Set-NetIPInterface -InterfaceAlias $REAL -AddressFamily IPv4 -Forwarding Enabled
    check "real network: with forwarding on, this computer does not reach it (control)" (count (& $T connect "${GH}:443") 'ERROR') 1
  } finally {
    # As it was: the checks above found it off.
    Set-NetIPInterface -InterfaceAlias $REAL -AddressFamily IPv4 -Forwarding Disabled
  }

  check "gateway: off, the device gets nowhere" (count (dev connect "to=${GH}:443") 'ERROR') 1
  '{"on":false,"gateway":{"on":true,"interface":"SnakeTestLan","devices":[{"name":"tv","address":"10.77.0.2"}]}}' | Set-Content -Path "$BIN\gw.json" -Encoding ascii
  $r = api PUT /v1/server "@$BIN\gw.json"
  check "gateway: switched on" (count $r '"error"') 0
  $g = gwRunning
  "gateway status: $($g | ConvertTo-Json -Compress)"
  check "gateway: running on the device's network" "$($g.running) $($g.interface) $($g.address) $($g.dns)" "True SnakeTestLan 10.77.0.1 198.18.0.2"
  check "gateway: forwarding on the device's network and the adapter" "$(fwd SnakeTestLan) $(fwd $IF) $(fwd SnakeTestFar)" "Enabled Enabled Disabled"
  check "gateway: six WFP filters" (wfpFilters) 6
  check "gateway: recorded for a crash" (gwState) $true
  check "gateway: the device reaches the internet" (dev connect "to=${GH}:443") "connected"
  check "gateway: lookup through the helper's DNS" ([bool]((dev lookup "server=198.18.0.2&name=github.com") -match '^\d+\.\d+\.\d+\.\d+$')) $true
  check "gateway: address policy through the tunnel" ((dev get "to=10.9.0.1:80") -split ':')[0] "tunnel 10.9.0.2"
  check "gateway: records name the device" ((count (api GET /v1/records) '"device":"tv"') -gt 0) $true
  # Lookups the device sends from addresses not its own: one outside its
  # network, and this computer's own there (posing as this computer).
  # The answers cannot come back; whether the helper saw the names
  # tells. The same from its own address is the control.
  dev lookup "server=198.18.0.2&name=spoof-outside.github.com&from=10.99.0.2" | Out-Null
  dev lookup "server=198.18.0.2&name=spoof-own.github.com&from=10.77.0.1" | Out-Null
  dev lookup "server=198.18.0.2&name=spoof-control.github.com" | Out-Null
  $names = api GET /v1/records
  check "gateway: a lookup from the device's address is seen (control)" ((count $names 'spoof-control.github.com') -gt 0) $true
  check "gateway: none from an address outside its network (filters, then the helper)" (count $names 'spoof-outside.github.com') 0
  check "gateway: none posing as this computer" (count $names 'spoof-own.github.com') 0
  # Control: without the filter for this computer's own addresses,
  # Windows forwards the same into the helper, which takes it for this
  # computer's own. The helper puts the filter back by itself (30 s).
  # (Tried up to three times: the helper's own re-add can come between
  # the delete and the lookup.)
  $in = $false
  foreach ($try in 1..3) {
    & $T wfp-delete '{536E616B-6567-7738-9A21-736E616B6517}' | Out-Null
    dev lookup "server=198.18.0.2&name=spoof-own$try.github.com&from=10.77.0.1" | Out-Null
    if ((count (api GET /v1/records) "spoof-own$try.github.com") -gt 0) { $in = $true; break }
  }
  check "control: without its filter, a lookup posing as this computer gets in" $in $true
  foreach ($i in 1..45) { if ((wfpFilters) -eq 6) { break }; Start-Sleep 1 }
  check "gateway: a deleted filter comes back" (wfpFilters) 6
  check "gateway: this computer's address on its network is reached" (dev connect "to=10.77.0.1:8099") "connected"
  check "gateway: the adapter's own address is not" (count (dev connect "to=198.18.0.1:8099") 'ERROR') 1
  # With forwarding on there too, only the filters stop it (the control
  # at the end shows Windows would forward it).
  Set-NetIPInterface -InterfaceAlias SnakeTestFar -AddressFamily IPv4 -Forwarding Enabled
  check "gateway: another network of this computer's is not" (count (dev get "to=10.78.0.2:80") 'ERROR') 1
  Set-NetIPInterface -InterfaceAlias SnakeTestFar -AddressFamily IPv4 -Forwarding Disabled
  check "gateway: this computer still reaches the internet" (& $T connect "${GH}:443") "connected"

  # The helper dies with gateway mode on: Windows must not forward the
  # device past the policies (forwarding stays on, the filters drop it).
  Stop-Process -Id $SNK.Id -Force
  $SNK.WaitForExit(10000) | Out-Null
  # Its watchdog must not hit a later process that gets the same id.
  Stop-Job $DOG
  Start-Sleep 2
  check "crash: forwarding still on" (fwd SnakeTestLan) "Enabled"
  check "crash: the filters stay" (wfpFilters) 6
  check "crash: the device gets nowhere" (count (dev connect "to=${GH}:443") 'ERROR') 1
  Set-NetIPInterface -InterfaceAlias SnakeTestFar -AddressFamily IPv4 -Forwarding Enabled
  check "crash: nor to another network" (count (dev get "to=10.78.0.2:80") 'ERROR') 1
  Set-NetIPInterface -InterfaceAlias SnakeTestFar -AddressFamily IPv4 -Forwarding Disabled

  $SNK = Start-Process -FilePath "$BIN\snaked.exe" -ArgumentList '-config', "$BIN\client.json", '-socket', $PIPE -RedirectStandardOutput "$BIN\snaked2.out" -RedirectStandardError "$BIN\snaked2.log" -PassThru -WindowStyle Hidden
  $DOG2 = Start-Job -ArgumentList $SNK.Id -ScriptBlock { param($id) Start-Sleep 120; Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
  foreach ($i in 1..100) { if (Test-Path $PIPE) { break }; Start-Sleep -Milliseconds 100 }
  $IF = (api GET /v1/status | ConvertFrom-Json).interface
  $g = gwRunning
  check "restart: gateway mode back" "$($g.running)" "True"
  check "restart: forwarding on again" "$(fwd SnakeTestLan) $(fwd $IF)" "Enabled Enabled"
  check "restart: one set of filters" (wfpFilters) 6
  check "restart: the device reaches the internet" (dev connect "to=${GH}:443") "connected"

  '{"on":false,"gateway":{"on":false}}' | Set-Content -Path "$BIN\gw.json" -Encoding ascii
  api PUT /v1/server "@$BIN\gw.json" | Out-Null
  check "gateway off: forwarding off" "$(fwd SnakeTestLan) $(fwd $IF)" "Disabled Disabled"
  check "gateway off: filters gone" (wfpFilters) 0
  check "gateway off: record gone" (gwState) $false
  check "gateway off: the device gets nowhere" (count (dev connect "to=${GH}:443") 'ERROR') 1

  # The devices' network as the one this computer reaches the Internet
  # by: the helper reads the devices' packets, Windows forwards none.
  Stop-Process -Id $SNK.Id -Force
  $SNK.WaitForExit(10000) | Out-Null
  Stop-Job $DOG2
  $SNK = Start-Process -FilePath "$BIN\snakedreal.exe" -ArgumentList '-config', "$BIN\client.json", '-socket', $PIPE -RedirectStandardOutput "$BIN\snaked3.out" -RedirectStandardError "$BIN\snaked3.log" -PassThru -WindowStyle Hidden
  $DOG3 = Start-Job -ArgumentList $SNK.Id -ScriptBlock { param($id) Start-Sleep 120; Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
  foreach ($i in 1..100) { if (Test-Path $PIPE) { break }; Start-Sleep -Milliseconds 100 }
  foreach ($i in 1..100) { $S = api GET /v1/status; if ("$S" -match '"version"' -and "$S" -notmatch '"error":"starting"') { break }; Start-Sleep -Milliseconds 100 }
  $IF = (api GET /v1/status | ConvertFrom-Json).interface
  check "read: off, the device gets nowhere" (count (dev connect "to=${GH}:443") 'ERROR') 1
  '{"on":false,"gateway":{"on":true,"interface":"SnakeTestLan","devices":[{"name":"tv","address":"10.77.0.2"}]}}' | Set-Content -Path "$BIN\gw.json" -Encoding ascii
  api PUT /v1/server "@$BIN\gw.json" | Out-Null
  $g = gwRunning
  check "read: gateway mode runs" "$($g.running) $($g.interface)" "True SnakeTestLan"
  check "read: Windows forwards from the adapter only" "$(fwd SnakeTestLan) $(fwd $IF)" "Disabled Enabled"
  check "read: four WFP filters and the firewall's rule" "$(wfpFilters) $(fwRule)" "4 1"
  check "read: the device reaches the internet" (dev connect "to=${GH}:443") "connected"
  check "read: lookup through the helper's DNS" ([bool]((dev lookup "server=198.18.0.2&name=github.com") -match '^\d+\.\d+\.\d+\.\d+$')) $true
  check "read: address policy through the tunnel" ((dev get "to=10.9.0.1:80") -split ':')[0] "tunnel 10.9.0.2"
  check "read: records name the device" ((count (api GET /v1/records) '"device":"tv"') -gt 0) $true
  dev lookup "server=198.18.0.2&name=read-outside.github.com&from=10.99.0.2" | Out-Null
  dev lookup "server=198.18.0.2&name=read-own.github.com&from=10.77.0.1" | Out-Null
  dev lookup "server=198.18.0.2&name=read-control.github.com" | Out-Null
  $names = api GET /v1/records
  check "read: a lookup from the device's address is seen (control)" ((count $names 'read-control.github.com') -gt 0) $true
  check "read: none from an address outside its network, none posing as this computer" (count $names 'read-(outside|own).github.com') 0
  check "read: this computer's address on its network is reached" (dev connect "to=10.77.0.1:8099") "connected"
  check "read: the adapter's own address is not" (count (dev connect "to=198.18.0.1:8099") 'ERROR') 1
  check "read: another network of this computer's is not" (count (dev get "to=10.78.0.2:80") 'ERROR') 1
  # Someone deletes the firewall's rule.
  netsh advfirewall firewall delete rule name="Snake gateway" | Out-Null
  foreach ($i in 1..45) { if ((fwRule) -eq 1) { break }; Start-Sleep 1 }
  check "read: a deleted firewall rule comes back" (fwRule) 1
  check "read: and the device reaches the internet" (dev connect "to=${GH}:443") "connected"
  # The interface goes and comes back, for IPv4 (the stand-in's adapter
  # does not survive being switched off altogether).
  Disable-NetAdapterBinding -Name SnakeTestLan -ComponentID ms_tcpip
  Enable-NetAdapterBinding -Name SnakeTestLan -ComponentID ms_tcpip
  foreach ($i in 1..50) { if (Get-NetIPInterface -InterfaceAlias SnakeTestLan -AddressFamily IPv4 -ErrorAction SilentlyContinue) { break }; Start-Sleep -Milliseconds 100 }
  if (-not (Get-NetIPAddress -InterfaceAlias SnakeTestLan -IPAddress 10.77.0.1 -ErrorAction SilentlyContinue)) { "the address went too"; New-NetIPAddress -InterfaceAlias SnakeTestLan -IPAddress 10.77.0.1 -PrefixLength 24 -PolicyStore ActiveStore | Out-Null }
  foreach ($i in 1..100) { if ((Get-NetIPAddress -IPAddress 10.77.0.1 -ErrorAction SilentlyContinue).AddressState -eq 'Preferred') { break }; Start-Sleep -Milliseconds 100 }
  Start-Sleep 7 # a look
  (api GET /v1/status | ConvertFrom-Json).gateway | ConvertTo-Json -Compress
  check "read: after its interface was gone, the device reaches the internet" (dev connect "to=${GH}:443") "connected"
  check "read: this computer still reaches the internet" (& $T connect "${GH}:443") "connected"
  Stop-Process -Id $SNK.Id -Force
  $SNK.WaitForExit(10000) | Out-Null
  Stop-Job $DOG3
  Start-Sleep 2
  check "read, crash: the device gets nowhere" "$(fwd SnakeTestLan) $(count (dev connect "to=${GH}:443") 'ERROR')" "Disabled 1"
  # The next start without gateway mode undoes the rest.
  Remove-Item "$BIN\server.json" -ErrorAction SilentlyContinue
  $SNK = Start-Process -FilePath "$BIN\snaked.exe" -ArgumentList '-config', "$BIN\client.json", '-socket', $PIPE -RedirectStandardOutput "$BIN\snaked4.out" -RedirectStandardError "$BIN\snaked4.log" -PassThru -WindowStyle Hidden
  $DOG4 = Start-Job -ArgumentList $SNK.Id -ScriptBlock { param($id) Start-Sleep 60; Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
  foreach ($i in 1..100) { if (Test-Path $PIPE) { break }; Start-Sleep -Milliseconds 100 }
  $IF = (api GET /v1/status | ConvertFrom-Json).interface
  check "read, next start: nothing is left" "$(wfpFilters) $(fwRule) $(gwState) $(fwd $IF)" "0 0 False Disabled"
  # The same forwarding as with gateway mode on, without the filters:
  # Windows forwards to the far network and delivers to the adapter's
  # address by itself, so the checks above were the filters' doing.
  foreach ($a in 'SnakeTestLan', 'SnakeTestFar', $IF) { Set-NetIPInterface -InterfaceAlias $a -AddressFamily IPv4 -Forwarding Enabled }
  check "control: Windows forwards to the far network by itself" (dev get "to=10.78.0.2:80") "far 10.77.0.2"
  check "control: and to the adapter's own address" (dev connect "to=198.18.0.1:8099") "connected"
  foreach ($a in 'SnakeTestLan', 'SnakeTestFar', $IF) { Set-NetIPInterface -InterfaceAlias $a -AddressFamily IPv4 -Forwarding Disabled }
  Stop-Process -Id $DEV.Id, $ECHO.Id -Force -ErrorAction SilentlyContinue
  Remove-NetFirewallRule -DisplayName 'snake-e2e' -ErrorAction SilentlyContinue
  if ($script:fail) { "--- lan-device log"; Get-Content "$BIN\dev.err" -ErrorAction SilentlyContinue; "--- first helper's log"; Get-Content "$BIN\snaked.log" -Tail 40 -ErrorAction SilentlyContinue }

  "--- routes while running"
  Get-NetRoute -AddressFamily IPv4 | Sort-Object DestinationPrefix | Format-Table -AutoSize DestinationPrefix, NextHop, InterfaceAlias, RouteMetric, InterfaceMetric | Out-String -Width 200
} else {
  check "helper started" "no" "yes"
}

Stop-Process -Id $SNK.Id -Force -ErrorAction SilentlyContinue
$SNK.WaitForExit(10000) | Out-Null
Stop-Job $DOG; Remove-Job $DOG -Force
foreach ($d in $DOG2, $DOG3, $DOG4) { if ($d) { Stop-Job $d; Remove-Job $d -Force } }
# Windows removes a killed helper's adapter by itself, mostly within 2 s.
foreach ($i in 1..30) { if ((routes) -eq 0) { "gone after about $($i / 2) s"; break }; Start-Sleep -Milliseconds 500 }
check "after stop: half routes gone" (routes) 0
check "after stop: internet reachable" (& $T connect "${GH}:443") "connected"
check "after stop: Windows' own lookup works" ([bool](Resolve-DnsName github.com -Type A -DnsOnly -ErrorAction SilentlyContinue)) $true
Stop-Process -Id $SRV.Id -Force -ErrorAction SilentlyContinue
"--- snaked log"; Get-Content "$BIN\snaked.log", "$BIN\snaked2.log", "$BIN\snaked3.log", "$BIN\snaked4.log" -ErrorAction SilentlyContinue

# The helper installs itself as a Windows service, as the app's Helper
# page does it, and removes itself again.
"--- install as a system service"
$SID = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$PF = Join-Path $env:ProgramFiles 'Snake'
$PD = Join-Path $env:ProgramData 'Snake'
$DOG = Start-Job -ScriptBlock { Start-Sleep 200; sc.exe stop SnakeHelper; sc.exe delete SnakeHelper }
$PIPE = '\\.\pipe\snake'
# wintun.dll runs inside the service: one that is not signed, or by
# someone else, is refused and nothing is installed.
$BAD = Join-Path $BIN 'bad'
New-Item -ItemType Directory -Path $BAD | Out-Null
Copy-Item "$BIN\snaked.exe" $BAD
Copy-Item $T "$BAD\wintun.dll"
$out = "$(& "$BAD\snaked.exe" install -socket-owner $SID 2>&1)"; $out
check "install refuses an unsigned wintun.dll" ($out -match 'not the one its makers signed') $true
Copy-Item "$PSHOME\System.Management.Automation.dll" "$BAD\wintun.dll"
$out = "$(& "$BAD\snaked.exe" install -socket-owner $SID 2>&1)"; $out
check "install refuses a wintun.dll someone else signed" ($out -match 'signed by "Microsoft') $true
check "a refused install leaves no files" (@(Get-ChildItem $PF -Name -ErrorAction SilentlyContinue) -join ',') ""
check "a refused install leaves no service" ([bool](Get-Service SnakeHelper -ErrorAction SilentlyContinue)) $false
# Every user may make folders in ProgramData, and who made one can open
# it again whatever its permissions say: a Snake folder made beforehand
# by an ordinary user is moved aside with what is in it, a link too.
"--- ProgramData"; icacls $env:ProgramData
Remove-Item -Recurse -Force $PD -ErrorAction SilentlyContinue
$PW = 'Aa1!' + [Guid]::NewGuid().ToString('N')
New-LocalUser -Name snaketest -Password (ConvertTo-SecureString $PW -AsPlainText -Force) | Out-Null
$CRED = [Management.Automation.PSCredential]::new("$env:COMPUTERNAME\snaketest", (ConvertTo-SecureString $PW -AsPlainText -Force))
Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -Credential $CRED -WorkingDirectory "$env:SystemRoot\System32" -Wait -WindowStyle Hidden -ArgumentList "/c mkdir $PD && echo planted> $PD\client.json"
check "data folder: an ordinary user can make it" "$((Get-Acl $PD).Owner)" "$env:COMPUTERNAME\snaketest"
$out = "$(& "$BIN\snaked.exe" install -socket-owner $SID 2>&1)"; $out
check "data folder: someone else's is not used" ($out -match 'an ordinary user made it' -and $out -match 'installed and running') $true
check "data folder: what was planted is not there" ("$(Get-Content "$PD\client.json" -ErrorAction SilentlyContinue)" -match 'planted') $false
check "data folder: it was moved aside" (@(Get-Content "$PD.*.old\client.json") -join ',') "planted"
"owner: $((Get-Acl $PD).Owner)"
check "data folder: the administrators own it" ((Get-Acl $PD).Owner) "BUILTIN\Administrators"
Set-Content "$PD\kept.txt" 'kept'
# Explorer's "Continue" lets the person in: closed again, data kept, and
# a file they made in between is no longer theirs.
icacls $PD /grant 'Users:(OI)(CI)F' | Out-Null
Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -Credential $CRED -WorkingDirectory "$env:SystemRoot\System32" -Wait -WindowStyle Hidden -ArgumentList "/c mkdir $PD\sub && echo theirs> $PD\sub\theirs.txt"
check "data folder: an ordinary user gets into an opened one" "$((Get-Acl "$PD\sub\theirs.txt").Owner)" "$env:COMPUTERNAME\snaketest"
$HELD = [IO.File]::Open("$PD\kept.txt", 'Open', 'Read', 'ReadWrite')
$out = "$(& "$BIN\snaked.exe" install -socket-owner $SID 2>&1)"; $out
$SVC = Get-Service SnakeHelper; $SVC.WaitForStatus('Running', [TimeSpan]::FromSeconds(20))
check "data folder: an open file in it is named as the reason" ("$($out -match 'close programs')," + $SVC.Status + ',' + @(Get-Item "$PD.*.new").Count) "True,Running,0"
$HELD.Close()
check "data folder: ours stays at the next install" ("$(& "$BIN\snaked.exe" install -socket-owner $SID 2>&1)," + (Get-Content "$PD\kept.txt")) "installed and running,kept"
check "data folder: files are the administrators'" ((Get-Acl "$PD\sub\theirs.txt").Owner) "BUILTIN\Administrators"
check "data folder: the opened one is gone" (@(Get-Item "$PD.*.old").Count) 1
check "data folder: closed again" (@((Get-Acl $PD).Access + (Get-Acl "$PD\kept.txt").Access + (Get-Acl "$PD\sub\theirs.txt").Access | Where-Object { $_.IdentityReference -notmatch 'SYSTEM|Administrators' }).Count) 0
check "data folder: uninstall" (& "$BIN\snaked.exe" uninstall 2>&1) "removed"
Remove-Item -Recurse -Force $PD, "$PD.*.old"
$LINKED = Join-Path $BIN 'linked'
New-Item -ItemType Directory $LINKED | Out-Null
$SDDL = (Get-Acl $LINKED).Sddl
New-Item -ItemType Junction -Path $PD -Target $LINKED | Out-Null
$out = "$(& "$BIN\snaked.exe" install -socket-owner $SID 2>&1)"; $out
check "data folder: a link is not followed" ("$($out -match 'a file or a link')," + ((Get-Acl $LINKED).Sddl -eq $SDDL) + ',' + @(Get-ChildItem $LINKED).Count) "True,True,0"
check "data folder: uninstall again" (& "$BIN\snaked.exe" uninstall 2>&1) "removed"
Get-Item "$PD.*.old" | ForEach-Object { $_.Delete() } # the link, not what it names
Remove-LocalUser snaketest
# A folder an earlier version made: only its permissions were set.
Remove-Item -Recurse -Force $PD
New-Item -ItemType Directory $PD | Out-Null
icacls $PD /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null
"earlier version's owner: $((Get-Acl $PD).Owner)"
Set-Content "$PD\kept.txt" 'kept'
check "install" (& "$BIN\snaked.exe" install -socket-owner $SID 2>&1) "installed and running"
$svc = Get-CimInstance Win32_Service -Filter "Name='SnakeHelper'"
$svc | Format-List Name, State, StartMode, StartName, PathName | Out-String -Width 300
check "service is running" $svc.State "Running"
check "service starts with Windows" $svc.StartMode "Auto"
check "service runs as the system" $svc.StartName "LocalSystem"
check "helper and wintun.dll are in Program Files" (@(Get-ChildItem $PF -Name | Sort-Object) -join ',') "snaked.exe,wintun.dll"
check "the helper can be asked" (count (api GET /v1/status) '"mode":"isolated"') 1
$acl = (Get-Acl $PD).Access | ForEach-Object { "$($_.IdentityReference)=$($_.FileSystemRights)" }
"data folder access: $($acl -join '; ')"
check "data folder: an earlier version's stays" "$(Get-Content "$PD\kept.txt" -ErrorAction SilentlyContinue)" "kept"
check "data folder is closed to ordinary users" (@((Get-Acl $PD).Access | Where-Object { $_.IdentityReference -notmatch 'SYSTEM|Administrators' }).Count) 0
# The app tells an outdated helper by this value.
check "installed helper reports its build" ((api GET /v1/status | ConvertFrom-Json).build) (Get-FileHash "$BIN\snaked.exe" -Algorithm SHA256).Hash.ToLower()
check "installed: internet reachable" (& $T connect "${GH}:443") "connected"
$P1 = (Get-CimInstance Win32_Service -Filter "Name='SnakeHelper'").ProcessId
Stop-Process -Id $P1 -Force
Start-Sleep 15
$P2 = (Get-CimInstance Win32_Service -Filter "Name='SnakeHelper'").ProcessId
check "installed: starts again when it is killed" ($P2 -and $P2 -ne $P1 -and (Test-Path $PIPE)) $true
# The app's Restart: the helper ends with a non-zero code and the
# service's recovery action (restart after 5 s) starts it again.
$P1 = (Get-CimInstance Win32_Service -Filter "Name='SnakeHelper'").ProcessId
check "the app can ask for a restart" (count (api POST /v1/restart) 'restarting') 1
Start-Sleep 15
$P2 = (Get-CimInstance Win32_Service -Filter "Name='SnakeHelper'").ProcessId
check "installed: restarts when the app asks" ($P2 -and $P2 -ne $P1 -and (Test-Path $PIPE)) $true
$out = "$(& "$BAD\snaked.exe" install -socket-owner $SID 2>&1)"
check "a refused reinstall leaves the helper running" ("$($out -match 'signed by')," + (Get-Service SnakeHelper).Status) "True,Running"
check "reinstall over a running one" (& "$BIN\snaked.exe" install -socket-owner $SID 2>&1) "installed and running"
check "uninstall" (& "$BIN\snaked.exe" uninstall 2>&1) "removed"
Stop-Job $DOG; Remove-Job $DOG -Force
Start-Sleep 2
check "removed: no service" ([bool](Get-Service SnakeHelper -ErrorAction SilentlyContinue)) $false
check "removed: no files" (Test-Path $PF) $false
check "removed: half routes gone" (routes) 0
check "removed: internet reachable" (& $T connect "${GH}:443") "connected"
"--- service log"; Get-Content "$PD\snake.log" -Tail 25 -ErrorAction SilentlyContinue
if ($script:fail) { "--- server log"; Get-Content "$BIN\server.log", "$BIN\server.err" -ErrorAction SilentlyContinue }
exit $script:fail
