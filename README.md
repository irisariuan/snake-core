# snake-core

The shared routing core of the Snake App (Mac, iPhone, Windows, Linux,
Android). The platform apps live in
[snake-app](https://github.com/irisariuan/snake-app); the router side is
[snake](https://github.com/irisariuan/snake).

The Snake App has two modes, which can be on together (all names:
[GLOSSARY.md](https://github.com/irisariuan/snake-app/blob/main/GLOSSARY.md)):

* **Snake Client**: routes the traffic of its own device and connects to a
  Snake Server or any other VPN server.
* **Snake Server** (on computers): lets other devices connect and routes
  their traffic by this device's policies.

Both support Snakey. A Snake Client works in one of two ways (`mode` in the
settings):

* **Alone** (`isolated`): the device runs its own tunnels and splits traffic with the
  router's rule language, plus one match the router does not have: the app
  that opened the connection.
* **With my router** (`connected`): at home, traffic keeps going through the router. The client tells
  the router which tunnel the traffic it sees should use. The router never
  hands tunnel keys to a client.

What each part of a rule is called, and every command and option, is in
[RULES.md](RULES.md).

## Packages

| Package | What it does |
|---|---|
| `capture` | Turns the packets of the virtual interface into connections (userspace network stack) |
| `flows` | Connections from Apple's network extension in the Mac app, beside the virtual interface |
| `wg` | WireGuard tunnels inside the core, with no interface of their own |
| `engine` | The data path: app lookup, name memory from DNS, decide, carry |
| `procinfo` | The program behind a connection (macOS so far) |
| `platform` | Per operating system: virtual interface, routes, sockets outside the capture (Linux, macOS) |
| `server` | The Snake Server: a Snakey server for other devices (computers): their connections go through this device's policies, matched with `device:NAME`. Also a WireGuard server for devices with any WireGuard app, the same way |
| `gateway` | Gateway mode (Linux, macOS, Windows): devices without the app use this computer as their gateway and DNS, and go through its policies as `device:NAME`. |
| `daemon`, `cmd/snaked` | The background helper and its local API |
| `cmd/snake` | The terminal command: status, tunnels, policies, and `snake server` (this computer as a server for other devices; on Linux, where there is no app yet, the only way to set it up), `snake control` (paired devices on the network may manage this computer) and `snake computers` (those this one manages; `snake -on NAME …` runs almost any command there). `snake help` lists the commands |
| `internal/browserlink`, `daemon/browser.go` | Snake's extension in Chrome, Firefox and Safari: how a site goes, adding it to a policy, pause. Chrome and Firefox start `snake` for it and talk to it over stdin and stdout; it hands each message to `POST /v1/browser` and to no other call |

`shared/` is a Go module of its own: the packages the router
([snake](https://github.com/irisariuan/snake)) uses too, so that one fix
serves both. The router pins a commit of it; a change there reaches routers
when that pin moves. It must not import the rest of snake-core.
Each folder is one feature: a program takes those it needs.

| Package | What it does |
|---|---|
| `shared/sni` | The server name at the start of a TLS or QUIC connection |
| `shared/match`, `shared/rulefile` | Rule matching and the rule file format: the client and the router read rules the same way |
| `shared/ruleset` | What the rules of one policy do with a connection (route it, refuse it, leave it), with the memory of `if:`, `route:` and `drop[...]:` rules |
| `shared/decide` | Where a new connection goes: which policies are for the app or device, in which order, at which place. It asks `shared/ruleset` about each |
| `shared/sitelist` | The list of the sites whose HTTPS is intercepted: the rule format for names, what is done with their traffic (`drop:example.com/ads`, see action.go), values in quotation marks (see quote.go), and how the list is saved for older versions |
| `shared/content` | Content rules for intercepted HTTP messages: matching and editing addresses, headers and bodies |
| `shared/export` | Intercepted requests written down for other tools: a curl command, a HAR file |
| `shared/config` | The settings: tunnels, policies, rule lists, app rules, how a DNS server is asked, HTTPS interception and its content rules. The router takes only parts of it so far |
| `shared/intercept` | HTTPS interception for listed sites (off by default): the certificate authority, connections to the sites with their names hidden (ECH) where they can be, what apps refuse. A program says in the fields of `Proxy` and `Request` what it does its own way |
| `shared/intercept/inspect` | Rules for what is in intercepted messages (record, block, replace), and the live viewer's events, kept in memory only |
| `shared/inspect` | Content rules on the HTTP messages of intercepted connections, and the live viewer of them; holds requests and answers for a person to edit, and sends requests again |
| `shared/tryrule` | Interception rules made from a kept request, and tried on one: what they would have done, without sending anything |
| `shared/parsed` | What the live viewer kept, ready to be drawn: coloured texts, forms, headers, pictures, and Protobuf by its field numbers, also in the frames of gRPC, gRPC-Web and Connect |
| `shared/mitm` | Parts of HTTPS interception: certificate authority, ECH lookup, relay as bytes or HTTP |
| `shared/extension` | Extensions: the user's JavaScript that a rule calls, with limits on time and memory, here or in a process without rights. Its engine is `third_party/libquickjs`, a changed copy (see `update.py` there); a program that uses it needs the same `replace` line as `shared/go.mod` |
| `shared/asn` | The address ranges of a network number (`asn:` rules) |
| `shared/choose` | Which of its tunnels a policy uses: by their order, or by what was measured |
| `shared/speedtest` | How fast a tunnel downloads: one bounded download through it, for policies that choose by speed |
| `shared/wgconf` | WireGuard configuration files |
| `shared/dnsanswer` | What a DNS response says: the names it goes through, the addresses |
| `shared/dnslookup` | One DNS question to a chosen server, with every record of the answer |
| `shared/dnslists` | The well-known encrypted DNS resolvers, and the names that turn encrypted DNS off |
| `shared/securedns` | The client for DNS over TLS and over HTTPS, with kept connections |
| `shared/snakeyconf` | A snakey tunnel as a device keeps it: its settings, server invites, and what a dial needs |
| `shared/control` | Being managed by other devices on the local network: who may, each known by its key (TLS 1.3, both sides pinned), and the list of computers this one manages. `Manager` keeps the settings, pairs devices and has the API for it; the program answers the rest and says what is allowed (`Only`) |
| `shared/snakeypair` | Pairing by icons, both sides: join a server that waits, or wait for a device |
| `shared/snakeyserve` | The snakey server: protocols, keys, invites, devices, passes. The program says where the devices' packets go: into the capture stack here, to a kernel interface on the router |
| `shared/follow` | How a device takes over a router's policies: the messages, and how they are signed and encrypted |

For `asn:` rules the helper downloads the network's
address ranges from RIPEstat (`daemon/asn.go`), once a day, over a
connection that follows the policies like any other.

## Development

Go 1.26 or newer. `go test ./... && go -C shared test ./...`

`sudo sh test/e2e-linux.sh` runs the helper for real on Linux in private
network namespaces: a real virtual interface, a WireGuard server, DNS, and
the local API.

gVisor is pinned to the version wireguard-go is built against; newer
versions do not compile with it.

What has not run on a real Mac yet: everything in `platform/darwin.go` and
`procinfo/find_darwin.go`. They are written from Apple's kernel source and
wg-quick's macOS script and compile for macOS, nothing more.
