# snake-core

The shared routing core of the Snake client apps (Mac, iPhone, Windows,
Linux, Android). The platform apps live in
[snake-app](https://github.com/irisariuan/snake-app); the router side is
[snake](https://github.com/irisariuan/snake).

Two modes:

* **Isolated**: the device runs its own tunnels and splits traffic with the
  router's rule language, plus one match the router does not have: the app
  that opened the connection.
* **Connected**: traffic keeps going through the router. The client tells
  the router which tunnel the traffic it sees should use. The router never
  hands tunnel keys to a client.

## Packages

| Package | What it does |
|---|---|
| `config` | Configuration: tunnels, policies, rule lists, app rules |
| `decide` | Where a new connection goes: policy precedence as on the router |

Rule matching, the rule file format and ASN lookup come from
`github.com/irisariuan/snake/pkg/...`, so the client and the router read
rules the same way.

## Development

Go 1.26 or newer. `go test ./...`
