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
  which name an address belongs to. For a program that asks its own DNS server, a
  setting reads the server name at the start of the connection instead. On the Mac,
  the network extension can tell the name too.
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

### Programs

| Package | What it does |
|---|---|
| `daemon` | Puts it all together, and serves the API |
| `cmd/snaked`, `cmd/snake` | The helper and the [command](COMMAND.md) |
| `mobile` | The library for phone apps |
| `rules` | What the rule editors show: colors, mistakes, suggestions |
| `mistake` | Turns a crash into an error message |
| `internal/browserlink` | Snake's browser extension. Chrome and Firefox start `snake` and talk to it over stdin and stdout; Safari goes through the app. It passes messages to `POST /v1/browser` and to no other call |
| `internal/buildversion`, `internal/e2etool` | The version number; the far side of the end-to-end tests |

### `shared/`: also used by the router

One fix here serves the apps and the router. Two things follow:

- `shared/` must not import the rest of snake-core. It is a module of its own.
- The router pins one commit of it. A change reaches routers when that pin moves.

| Package | What it does |
|---|---|
| **Rules** (more in snake-hiss, below) | |
| `decide` | Which policy takes a connection |
| `config` | The settings |
| `asn` | The address ranges of a network number, for `asn:` |
| `rdns` | Reverse DNS names, for `matchReverseDNS=` |
| `sni` | The server name at the start of a TLS or QUIC connection |
| **DNS** | |
| `dnsanswer`, `dnslookup` | Reads an answer; asks one question |
| `dnslists` | The known encrypted DNS servers |
| `securedns` | DNS over TLS and over HTTPS |
| **HTTPS interception** | |
| `intercept`, `mitm` | Opens connections (off until the user switches it on): certificates, hidden names (ECH), HTTP |
| `inspect`, `intercept/inspect` | What is inside: the rules carried out, and the live viewer |
| `websock` | WebSocket messages |
| `paint` | The colors of JavaScript, JSON, HTML, XML and CSS |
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
| `control` | Being managed by other devices on the local network. Each is known by its key (TLS 1.3, both sides pinned) |
| `follow` | Taking over a router's policies and keeping up with them |
| `policysync` | Keeping the policies of a person's devices the same: joining what several devices changed, and what a device takes from it and gives. It also has the keys, and seals the document with them. `Link` joins the documents of two groups of devices, iCloud's and the home device's: any Mac can do that for all, also several side by side. The rest does the same as the iCloud sync in snake-app (SnakeKit's `Sync` folder). Only `homesync` uses it |
| `synchome` | Keeping what the devices share on a computer or router that is always on, with its last copies. The devices leave it encrypted, and there is no key for it there. On a router it can save them less often (`SaveEvery`); if the power goes before that, the devices bring what is missing again. It also joins a device that hands over the key with one that lacks it, and has the calls of a device (`Client`). The helper has it, off by default; no app shows it yet |
| `homesync` | A device's part in that: it keeps its policies the same as those at the home device. It says when to sync, remembers the key and the last round, and has what the apps show. The helper (`daemon.DeviceSync`) and the Android library have it. On a Mac it is a link to iCloud instead (`link.go`), and several Macs can be one: the Mac's policies sync through iCloud. It does nothing until a device is paired, and no app shows it yet |

A program that uses `extension` needs the `replace` line for
`modernc.org/libquickjs` from `shared/go.mod`: Snake uses a changed copy of that
JavaScript engine (`third_party/libquickjs`, see `update.py` there).

### snake-hiss: the rule language

The format of rules and the matching of sites are in a repository of their own,
[snake-hiss](https://github.com/irisariuan/snake-hiss). `go.mod` and
`shared/go.mod` must name the same commit of it, which CI checks. A new kind of rule goes there first.

| Package | What it does |
|---|---|
| `match`, `rulefile` | One rule, and the format of rule files |
| `ruleset` | What one policy's rules say about a connection, with the memory for `route:`, `if:` and `drop[…]:` |
| `sitelist` | MITM rules: which sites are opened, and what is done there |
| `content` | Rules for what is inside a request or an answer |
| `protobuf` | Reads Protobuf and gRPC without their .proto files, and as a text that can be edited |
| `suggest` | What can come next at the cursor of an editor |
| the root package `hiss`, and `convert` | Hiss, version 2 of the rule language, and the way from version 1 to it. A policy or rule list whose first line is `@rules 2` or `@rules 2.1` is in Hiss |
| `interception` | Hiss in a policy's MITM tab, and from version 2.1 on in `@place mitm { }` in its text and its rule lists |

## What the core sends by itself

This is what leaves the device without a program asking for it.

| To | What | When | By which way |
|---|---|---|---|
| `1.1.1.1`, else `8.8.8.8`, else `9.9.9.9`, port 443 | Opens a connection, to see whether a tunnel works | A policy has two or more tunnels, wants a country, or uses encrypted DNS without a kill switch. About every 30 seconds while the tunnel is in use, every 2 minutes to compare tunnels, every minute while one is down | through the tunnel |
| `ipinfo.io` | Asks in which country a tunnel comes out | A policy names a country: about every 10 minutes while in use. Also when you check a tunnel by hand | through the tunnel |
| `speed.cloudflare.com` | Downloads 5 MB, to measure a tunnel | A policy chooses its tunnel by speed: about every hour | through the tunnel |
| `1.1.1.1` (DNS) | Looks up the names above | The tunnel names no DNS server of its own | through the tunnel |
| RIPEstat | The address ranges of a network number | An `asn:` rule needs them: once a day | as the policies say |
| `stun.cloudflare.com`, and your meeting point | Finds this device's public address | Krait is in use. The STUN server only when you set none | directly |
| The network's DNS server | The names of your tunnel servers | A tunnel starts | directly |
| The DNS server that the site's own lookup goes to | Whether a site can hide its name (ECH) | The site is intercepted | as the policy says |
| A DNS server | The reverse name of an address | A rule has `matchReverseDNS=true` | through the policy's tunnel only |
| The router of the network you are on, whoever owns it | Is it one of your routers? | *With my router*, or as soon as a router is saved: every 30 seconds | the local network |
| Your saved routers | Their policies, and whether they changed | About every 10 minutes when away, if there is a tunnel to it. At home with the look above | the tunnel to it, or the local network |
| The last Snakey server of a chain | A session of its own, so that traffic skips the servers between | Your router allows it for a policy, or fast hop is on for a tunnel | directly: that server sees this device's own address |
| What an extension names | Its own requests | You allowed that extension to do so | as you allowed |

Nothing is sent to the makers of Snake.
