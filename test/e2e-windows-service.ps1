# End-to-end test of the helper as a Windows service. Needs an elevated
# shell and a working internet connection.
# Run: pwsh test/e2e-windows-service.ps1
#
# The service routes the whole machine for about a minute. A watchdog
# removes it whatever happens; its routes go away with its network
# adapter.
. (Join-Path $PSScriptRoot 'e2e-windows-common.ps1')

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
exit $script:fail
