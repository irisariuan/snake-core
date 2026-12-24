# Builds the Windows helper with OpenVPN inside, for the app to carry:
#
#   .\scripts\build-windows-helper.ps1 [-Out snaked.exe] [-Msys C:\msys64] [-Test]
#
# Go needs a C++ compiler for the OpenVPN 3 library, and on Windows that
# is MinGW-w64 (Go does not use Microsoft's compiler; the library's
# README has "Building with MinGW"). The compiler and the library's
# dependencies come from MSYS2 (https://www.msys2.org) and are only
# needed to build: OpenSSL and LZ4 are linked into the helper, fmt and
# asio (fetched from its own repository) are header only, so the helper that comes out needs no DLL
# besides Windows' own (and wintun.dll at run time, as before).
#
# -Test runs the OpenVPN client's and server's tests with the same setup instead of
# building the helper (it needs the openvpn program and an
# administrator).
param(
    [string] $Out = 'snaked.exe',
    [string] $Msys = 'C:\msys64',
    [switch] $Test
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not (Test-Path "$Msys\usr\bin\pacman.exe")) { throw "MSYS2 is not at $Msys (install it from https://www.msys2.org or pass -Msys)" }
if (-not (Test-Path 'third_party\openvpn3\client\ovpncli.cpp')) {
    git submodule update --init third_party/openvpn3
    if ($LASTEXITCODE -ne 0) { throw 'could not fetch the OpenVPN 3 source' }
}
$env:PATH = "$Msys\mingw64\bin;$Msys\usr\bin;$env:PATH"
& "$Msys\usr\bin\pacman.exe" -S --needed --noconfirm mingw-w64-x86_64-gcc mingw-w64-x86_64-openssl mingw-w64-x86_64-lz4 mingw-w64-x86_64-fmt
if ($LASTEXITCODE -ne 0) { throw 'pacman could not install the build tools' }
foreach ($f in 'lib\libssl.a', 'lib\libcrypto.a', 'lib\liblz4.a', 'include\fmt\format.h', 'bin\g++.exe') {
    if (-not (Test-Path "$Msys\mingw64\$f")) { throw "missing $Msys\mingw64\$f" }
}

# asio (header only, Boost Software License) from its own repository, at
# the release the Linux build is tested with (pacman found no package
# of the standalone asio).
$asioTag = 'asio-1-28-1'
$asioCommit = '1f8d154829b902dbc45a651587c6c6df948358e8'
$asioDir = Join-Path $env:TEMP "snake-$asioTag"
if (-not (Test-Path "$asioDir\asio\include\asio.hpp")) {
    if (Test-Path $asioDir) { Remove-Item -Recurse -Force $asioDir }
    git clone --quiet --depth 1 --branch $asioTag https://github.com/chriskohlhoff/asio.git $asioDir
    if ($LASTEXITCODE -ne 0) { throw 'could not fetch asio' }
}
if ((git -C $asioDir rev-parse HEAD) -ne $asioCommit) { throw 'asio is not the expected release' }

# One header of OpenVPN's TAP driver (the library reads the default
# gateway's hardware address with its definitions). That file is under
# the MIT licence (COPYRIGHT.MIT in the same repository).
$tapCommit = '0cad8664c2a51832df61f2e1853b6da317d1c129'
$tapHash = '0B9EA5E4B4DC2C2764FDE3383440AF9A11A1EAD3F2A4BBEC674BE40DA384D10E'
$tapDir = Join-Path $env:TEMP "snake-tap-$tapCommit"
$tapFile = Join-Path $tapDir 'tap-windows.h'
if (-not (Test-Path $tapFile)) {
    New-Item -ItemType Directory -Force $tapDir | Out-Null
    Invoke-WebRequest "https://raw.githubusercontent.com/OpenVPN/tap-windows6/$tapCommit/src/tap-windows.h" -OutFile $tapFile
}
if ((Get-FileHash $tapFile -Algorithm SHA256).Hash -ne $tapHash) { throw 'tap-windows.h is not the expected file' }

$env:CGO_ENABLED = '1'
$env:CC = 'gcc'
$env:CXX = 'g++'
$env:CGO_CXXFLAGS = "-O2 -I$($tapDir -replace '\\', '/') -I$($asioDir -replace '\\', '/')/asio/include"
g++ --version | Select-Object -First 1

if ($Test) {
    go test -tags openvpn3 -count=1 -v ./ovpn
    if ($LASTEXITCODE -ne 0) { throw 'the OpenVPN test failed' }
    go test -tags openvpn3 -count=1 -v -run TestRealServer ./ovpnsrv
    if ($LASTEXITCODE -ne 0) { throw 'the OpenVPN test failed' }
    return
}
# The version the apps show. Set here, because Go leaves the commit out
# without a word in some setups (GOFLAGS=-buildvcs=false).
$version = $env:SNAKE_VERSION
if (-not $version) { $version = git describe --tags --always --dirty }
if (-not $version) { throw 'git cannot tell the version: set $env:SNAKE_VERSION' }
go build -tags openvpn3 -ldflags "-X github.com/irisariuan/snake-core/internal/buildversion.Stamp=$version" -o $Out ./cmd/snaked
if ($LASTEXITCODE -ne 0) { throw 'the build failed' }
# Nothing from MSYS2 may be needed at run time.
$dlls = (objdump -p $Out | Select-String 'DLL Name: (.+)').Matches | ForEach-Object { $_.Groups[1].Value.Trim() }
$foreign = $dlls | Where-Object { $_ -match '^(lib|msys-)' }
if ($foreign) { throw "the helper still needs: $($foreign -join ', ')" }
"needs only: $($dlls -join ', ')"
Write-Host "built $Out ($version)"
