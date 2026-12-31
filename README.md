# snake-core

The routing core of the Snake App on Mac, iPhone, Windows, Linux and Android.
It decides, for every connection of a device, where that connection goes:
straight to the internet, through a VPN tunnel, or nowhere.

```
 a program opens a connection
        │
        ▼
 virtual interface ──▶ your policies ──┬──▶ directly
 (snake-core)          "netflix.com    ├──▶ through a tunnel: WireGuard, OpenVPN, Snakey
                        goes by the    ├──▶ to your router, which picks the tunnel
                        US tunnel"     └──▶ blocked
```

| Repository | What it is |
|---|---|
| **snake-core** (this one) | The core: a background helper, the `snake` command, and a library for the phone apps |
| [snake-app](https://github.com/irisariuan/snake-app) | The apps that people see |
| [snake](https://github.com/irisariuan/snake) | Snake for Asuswrt-Merlin routers. It uses the packages in `shared/` |
| [snakey-protocol](https://github.com/irisariuan/snakey-protocol) | Snakey, the VPN protocols |
| [snake-hiss](https://github.com/irisariuan/snake-hiss) | The rule language: reading rules and matching sites |

If you only want to use Snake, start at
[snake-app](https://github.com/irisariuan/snake-app).

## What it can do

The Snake App has two modes, and both can be on at once:

- **Snake Client**: routes the traffic of its own device. It works *alone*, with
  its own tunnels, or *with your router*: at home the router does the tunnels, and
  the client tells it which one a connection should use. The router never gives its
  tunnel keys away.
- **Snake Server** (on computers): other devices connect to this one, and its
  policies route their traffic too.

All names are in the
[glossary](https://github.com/irisariuan/snake-app/blob/main/GLOSSARY.md).

## Documents

| I want to | Read |
|---|---|
| Write rules | [RULES.md](RULES.md): every command and option, and where it works |
| Use Snake in a terminal, or on Linux | [docs/COMMAND.md](docs/COMMAND.md) |
| Know how the parts fit together | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Talk to the helper from a program | [docs/API.md](docs/API.md) |
| Build and test it | [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) |

## Quick start for developers

You need Go 1.26.12 or newer.

```sh
git clone https://github.com/irisariuan/snake-core && cd snake-core
go test ./... && go -C shared test ./...
```

On Linux you can run it right away. See
[Run it on Linux](docs/COMMAND.md#run-it-on-linux).

## Change these documents

The documents live here, beside the code. A change that alters a behavior, a
setting, a command or a build step changes its document in the same pull request.
The [wiki](https://github.com/irisariuan/snake-core/wiki) is a copy that is made
after each merge, so edits there are lost.
