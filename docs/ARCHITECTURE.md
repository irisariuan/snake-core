# How snake-core is built

## Three ways to run it

| Form | Made from | Used by |
|---|---|---|
| A background helper, `snaked`, with root rights | `cmd/snaked` | The Mac and Windows apps, and Linux |
| A library inside the app (gomobile) | `mobile` | The iPhone and Android apps |
| The packages in `shared/` | a Go module of its own | [The router](https://github.com/irisariuan/snake) |

An app never routes anything itself. It talks to the helper, or to the library,
over [one API](API.md).

## The way of a connection

```
 a program: example.org:443
     │  packets
     ▼
 platform   the virtual interface, and the routes that lead into it
     ▼
 capture    makes connections out of packets (the gVisor network stack)
     ▼
 engine     who asks? (procinfo)   which name? (lookups it answered itself)
     ▼
 decide     the first policy that is for this app and matches the target
     ▼
 engine     carries the data
     ├──▶ directly        a socket outside the capture
     ├──▶ a tunnel        wg · ovpn · snakey
     ├──▶ the router      tag: tells the router which tunnel to use
     ├──▶ intercept       opens HTTPS, if a rule asks for it, then one of the above
     └──▶ refused
```

- **Names come from DNS.** The engine answers the device's lookups, so it knows
  which name an address belongs to.
- **Tunnels have no interface.** WireGuard, OpenVPN and Snakey each run on a small
  network stack inside the process, so nothing else on the device can use them.
- **The Snake Server uses the same way.** What other devices send is put into the
  same engine, with the device's name instead of a program's.

## Packages

### The path of the data

| Package | What it does |
|---|---|
| `platform` | One part per operating system: the virtual interface, routes, sockets outside the capture, forwarding for other devices. Linux, macOS, Windows, and phones through the app |
| `capture` | Turns packets into connections |
| `flows` | The second source of connections: Apple's network extension in the Mac app |
| `engine` | The data path |
| `procinfo` | The program behind a connection. macOS and Windows; on Android the app asks the system |
| `wg`, `ovpn`, `snakey` | The tunnels. `ovpn` uses the OpenVPN 3 library and needs a build tag |
| `tag`, `router` | With a router: marks connections for it, and talks to its API |

### The Snake Server

| Package | What it does |
|---|---|
| `server` | The Snakey and WireGuard servers |
| `ovpnsrv` | The OpenVPN server. It runs the `openvpn` program |
| `gateway` | Gateway mode, for devices without any app |
| `inbound` | Opens the ports in Windows Firewall |
| `keepawake` | Keeps the computer from sleeping while it serves |

### Programs and helpers

| Package | What it does |
|---|---|
| `daemon` | Puts it all together, and serves the API |
| `cmd/snaked`, `cmd/snake` | The helper and the [command](COMMAND.md) |
| `mobile` | The library for phone apps |
| `rules` | What the rule editors show: colors, mistakes, suggestions |
| `mistake` | Turns a crash into an error message |
| `internal/browserlink` | Snake's browser extension. Chrome and Firefox start `snake` and talk to it over stdin and stdout. It passes messages to `POST /v1/browser` and to no other call |
| `internal/buildversion`, `internal/e2etool` | The version number; the far side of the end-to-end tests |

### `shared/`: also used by the router

One fix here serves the apps and the router. Two things follow:

- `shared/` must not import the rest of snake-core. It is a module of its own.
- The router pins one commit of it. A change reaches routers when that pin moves.

| Package | What it does |
|---|---|
| **Rules** | |
| `match`, `rulefile` | One rule, and the format of rule files |
| `ruleset` | What one policy's rules say about a connection, with the memory for `route:`, `if:` and `drop[…]:` |
| `decide` | Which policy takes a connection |
| `suggest` | What can come next at the cursor of an editor |
| `config` | The settings |
| `asn` | The address ranges of a network number, for `asn:` |
| `rdns` | Reverse DNS names, for `matchReverseDNS=` |
| `sni` | The server name at the start of a TLS or QUIC connection |
| **DNS** | |
| `dnsanswer`, `dnslookup` | Reads an answer; asks one question |
| `dnslists` | The known encrypted DNS servers |
| `securedns` | DNS over TLS and over HTTPS |
| **HTTPS interception** | |
| `sitelist` | MITM rules: which sites are opened, and what is done there |
| `intercept`, `mitm` | Opens connections: certificates, hidden names (ECH), HTTP |
| `content`, `inspect`, `intercept/inspect` | Rules for what is inside, and the live viewer |
| `websock` | WebSocket messages |
| `parsed` | Contents ready to be drawn: colored text, forms, pictures, Protobuf |
| `export`, `tryrule` | Requests as curl or HAR; rules made from a request, and tried on it |
| **Extensions** | |
| `extension` | The user's JavaScript, with limits on time and memory |
| `extension/keep`, `extension/ask` | Which may run; asking them about a connection |
| `extension/reach`, `extension/worker` | Their requests; a process without rights that runs them |
| **Tunnels** | |
| `choose`, `speedtest` | Which of its tunnels a policy uses, and measuring them |
| `wgconf`, `snakeyconf` | WireGuard files; the settings of a Snakey tunnel |
| `snakeyserve`, `snakeypair` | A Snakey server; pairing by icons |
| **Other devices** | |
| `control` | Being managed by other devices on the local network |
| `follow` | Taking over a router's policies and keeping up with them |

A program that uses `extension` needs the `replace` line for
`modernc.org/libquickjs` from `shared/go.mod`: Snake uses a changed copy of that
JavaScript engine (`third_party/libquickjs`, see `update.py` there).

## What goes to other servers

| What | When | Where |
|---|---|---|
| The address ranges for `asn:` rules | once a day, if a rule needs them | RIPEstat, by the way that the policies say |

Everything else that leaves the device is the person's own traffic, or was switched
on by them: speed tests, checks of a tunnel, lookups.
