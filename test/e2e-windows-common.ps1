# What the Windows end-to-end tests share: builds the helper and the
# test's tool in a new folder ($BIN), gets Wintun, and defines check.
# Read in by e2e-windows.ps1 and e2e-windows-service.ps1.
$ErrorActionPreference = 'Continue'
Set-Location (Join-Path $PSScriptRoot '..')
$BIN = Join-Path ([IO.Path]::GetTempPath()) ("snake-e2e-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $BIN | Out-Null

# throw, not exit: exit would end this file only, and the test would go on.
go build -o "$BIN\snaked.exe" ./cmd/snaked; if ($LASTEXITCODE) { throw 'no snaked.exe' }
go build -o "$BIN\e2etool.exe" ./internal/e2etool; if ($LASTEXITCODE) { throw 'no e2etool.exe' }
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

$GH = (Resolve-DnsName github.com -Type A | Where-Object Type -eq 'A' | Select-Object -First 1).IPAddress
"github.com is $GH (before)"
check "before: internet reachable" (& $T connect "${GH}:443") "connected"

# The helper's local API, at the caller's $PIPE.
function api { & $T api $PIPE @args }
