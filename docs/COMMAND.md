# The `snake` command

`snake` controls the Snake helper from a terminal, the same way the app does. It
works on every computer that runs the helper. On Linux, where there is no app yet,
it is the way to use Snake.

```
 snake (your terminal) ──▶ local socket ──▶ snaked, the helper (root) ──▶ routes, tunnels
```

You do not need `sudo` if the helper's socket belongs to you.

## Run it on Linux

You need Go 1.26.12 or newer, and `ip` from iproute2.

```sh
git clone https://github.com/irisariuan/snake-core && cd snake-core
go build -o . ./cmd/snaked ./cmd/snake
sudo mkdir -p -m 700 /etc/snake             # the settings are kept here
sudo ./snaked -socket-owner "$(id -u)"      # runs until you press Ctrl-C
```

In a second terminal:

```sh
./snake status
./snake import home.conf -name home         # a WireGuard file
./snake tunnels
./snake test -name example.org              # where would this go?
```

- This build has WireGuard and Snakey. OpenVPN needs a C++ library as well:
  [Build with OpenVPN](DEVELOPMENT.md#openvpn).
- Policies are part of the settings. Save them with `./snake config > s.json`,
  edit the file, and load it with `./snake config s.json`. How to write rules is in
  [RULES.md](../RULES.md). A rule for one app (`app:`) does not work on Linux yet.
- `snaked install` exists for macOS and Windows only. To start the helper with the
  machine, write a service for your system that runs the command above.

## Files

| | Linux | macOS | Windows |
|---|---|---|---|
| Settings | `/etc/snake/client.json` | `/etc/snake/client.json` | `%ProgramData%\Snake\client.json` |
| Socket | `/var/run/snake.sock` | `/var/run/snake.sock` | `\\.\pipe\snake` |
| Log of the installed service | none | `/var/log/snake.log` | `%ProgramData%\Snake\snake.log` |

The log begins anew at 4 MB. The one before it is beside it, with `.old` behind its name.

Beside the settings are `server.json` (the Snake Server), `control.json` and
`computers.json` (managing computers), `sync-home.json` and the folder `sync-home`
(syncing through this computer), `sync.json` (syncing this device's policies, once it is
paired for that), and `mitm-ca.pem` (the certificate authority of HTTPS interception).
**This folder is full of private keys. Share nothing from it.**

Another socket is named with `-socket PATH` or `SNAKE_SOCKET`.

## All commands

This is what `snake help` prints:

<!-- help: snake -->
```
snake controls the Snake helper.

  snake status                       state, mode, tunnels and totals
  snake start | stop                 start or stop routing
  snake mode [isolated|connected]    how the Snake Client works: alone
                                     (isolated) or with your router (connected)
  snake policies                     list policies
  snake enable|disable <policy>      turn a policy on or off (id or name)
  snake tunnels                      list tunnels
  snake check <tunnel>               see now whether anything answers through it,
                                     how fast, and in which country it comes out
  snake import <file> [-name N] [-user U]
                                     add a WireGuard .conf or OpenVPN .ovpn
  snake snakey <invite> [-name N] [-device D] [-bbr]
                                     add a Snakey tunnel from a server's invite
  snake remove <tunnel>              remove a tunnel (id or name)
  snake activity [-f] [-n N]         recent connections; -f keeps following
  snake test [-app P] [-name N] [-dst A]
                                     where such a connection would go
  snake lookup <name> [type] [-via direct|TUNNEL] [-server ADDRESS]
                                     ask DNS about a name or an address, where
                                     the policies send it unless -via says so
  snake logs [-f]                    what the helper reported lately
  snake extension test <code.js> [<tests.js>]
                                     run the tests of an extension; without a name
                                     they are in code.test.js
  snake server ...                   be a server for other devices
                                     (snake server help lists its commands)
  snake pause [minutes] | resume     let everything go directly for a while
  snake control ...                  let paired devices manage this computer
                                     (snake control help lists its commands)
  snake computers ...                computers this one manages
                                     (snake computers help lists its commands)
  snake config [file|-]              print the settings, or replace them

Options before the command: -json, -socket PATH (or SNAKE_SOCKET), and
-on NAME, which runs the command on a computer this one manages (all but
start, stop, extension, control and computers).
```

`-json` prints the helper's own answer, for scripts. The forms are described in
[API.md](API.md).

## Test an extension

```sh
snake extension test work-hours.js     # with the tests in work-hours.test.js
```

```
ok    takes the site in working hours
FAIL  leaves the evening alone
      line 6: expected false, got true

snake: 1 of 2 tests failed
```

The helper runs both files, without any effect and without saving them. The command ends
with an error when a test fails, so a script can go by it. How to write tests is in
[RULES.md](../RULES.md#test-an-extension).

## Be a server for other devices

`snake server` lets phones, TVs and other computers connect to this one. Four ways
can run side by side:

| Part | What the device needs | Default port |
|---|---|---|
| `snakey` | The Snake App, or the `snakey` program | On at first: Mamba 7443 UDP, Viper 4443 UDP. Off until you set them: Cobra 7443 TCP, Boa 4443 TCP, Krait (no port) |
| `wireguard` | Any WireGuard app | 51820, UDP |
| `openvpn` | Any OpenVPN app. This computer needs the `openvpn` program; the Mac and Windows apps bring it | 1194, UDP |
| `gateway` | Nothing: a TV or console sets this computer as its router, and `198.18.0.2` as its DNS server. `snake server` shows both | none |

Whatever a device sends goes through this computer's policies. A rule for one
device is `app:(device:NAME)`.

```sh
snake server set host=home.example.com      # what devices dial
snake server on
snake server pair                           # shows icons to enter on the device
```

<!-- help: snake server -->
```
snake server: let other devices use this computer as their server.

  snake server                       what runs, and the devices
  snake server on|off [snakey|gateway|openvpn|wireguard]
                                     switch a part on or off (default snakey)
  snake server set key=value ...     change the settings:
      host=NAME                      the name or address devices dial
      mamba=, cobra=                 on, off or a port
      krait=                         on or off: no port has to be open. Needs
      krait-meet=https://...         its meeting point (krait-stun= is optional)
      viper=, boa=                   on or off; port=N is the port of both
      routes=                        everything, or networks: 192.168.1.0/24,...
      address=10.98.0.1/24           the tunnel network
      mtu=N, passthrough=, bbr=      (mtu=0: automatic)
      interface=                     the gateway's interface (empty: automatic)
      openvpn-port=N, openvpn-tcp=, openvpn-network=
      wireguard-port=N, wireguard-network=
      awake=                         keep this computer awake while it serves
  snake server pair [-name N]        add a device: shows icons to enter on it
  snake server add <device code or pin> [-name N] [-mamba-key K]
                                     add a device by the code it shows
  snake server add <IP address> -name N
                                     name a device that uses the gateway
  snake server openvpn|wireguard add <name> [-host H] [-o FILE]
                                     add a device with any OpenVPN or WireGuard
                                     app, write its profile
  snake server remove <name>         remove a device
  snake server invite                the invite for devices added by code
```

## Manage computers from each other

One computer lets another one manage it. Both must be on the same local network.

```
 the computer to manage              the one that manages
 ──────────────────────              ────────────────────
 snake control on
 snake control pair    ── icons ──▶  snake computers pair
                                     snake -on NAME status
```

A paired device can do nearly everything the app on the computer can: it sees the
activity and the tunnels' keys, and changes settings. It cannot:

- start or stop the helper, or choose who manages the computer
- manage other computers through this one
- change HTTPS interception, or see the contents of intercepted connections
- allow an extension to run

<!-- help: snake control -->
```
snake control: let paired devices on your network manage this computer.
They may do what the Snake app here can, also see its activity and its
tunnels' keys and change every setting. They may not stop the helper or
choose who manages this computer.

  snake control                      whether it is on, and the devices
  snake control on [port=N] | off    switch it on or off
  snake control pair [-name N]       let a device in: shows icons to enter on it
  snake control remove <name>        let a device in no more
```

<!-- help: snake computers -->
```
snake computers: computers on your network that this one manages.

  snake computers                    list them
  snake computers nearby             those that wait for a device now
  snake computers pair [<address>] [-name N]
                                     pair by entering the icons it shows; -name is what
                                     this computer is called there
  snake computers set <computer> name=N | address=A
  snake computers remove <computer>  forget one

  snake -on <computer> status        run a command there: all but start, stop,
                                     extension, control and computers
```

## The helper itself

| Command | What it does |
|---|---|
| `snaked [flags]` | Runs the helper. It needs root (Windows: an administrator) |
| `snaked install [-socket-owner ID]` | Installs it as a service that starts with the system (macOS, Windows) |
| `snaked uninstall` | Stops and removes the service. The settings stay |
| `snaked version` | Prints the version |

| Flag | Meaning | Default |
|---|---|---|
| `-config FILE` | The settings | see [Files](#files) |
| `-socket PATH` | The socket (Windows: the named pipe) | see [Files](#files) |
| `-socket-owner ID` | The user who may control the helper: a user id, on Windows a security identifier (`S-1-…`) | root, or administrators |
| `-interface NAME` | The name of the virtual interface | chosen by the system; `snake0` on Linux |
