# ECH lab

An experiment: how Snake can inspect a listed site when the program itself uses
Encrypted Client Hello (RFC 9849), and whether sites that are not listed keep it.
It is a Go module of its own and no part of Snake uses it.

`echlab` plays everything on one computer, in a network with nothing outside it: sites
that share one outer name (`front.example`), their DNS (plain and over HTTPS), and
Snake between them and the browser. `events.jsonl` has what each part saw; `wire` is
what the network sees. All names, keys and certificates are made up for each run.

    go build -o echlab . && sudo ./run.sh firefox secure ownkey && python3 show.py results

Ways (`-way`): `none` (Snake today), `strip` (no ECH key in DNS answers for listed
sites), `dohblock` (`strip`, and the browser's own encrypted DNS refused), `dohopen`
(that DNS connection opened, and `strip` in it), `refuse` (the outer name answered with
Snake's certificate and ECH turned down), `ownkey` (the same, with Snake's own key to
try again with; the hello of a site that is not listed is sealed again for the site).

## Results (2026-12-24, Linux: Chrome 159, Edge 159, Firefox 162)

"Opened": Snake inspected the listed site. "Kept": the sites that are not listed still
used ECH from the browser to the site.

| Way | DNS from the system | The browser's own encrypted DNS, strict | Sites not listed |
|---|---|---|---|
| none (today) | not opened | not opened | kept |
| strip | opened | not opened | kept |
| dohblock | opened | no page loads | kept; Firefox (`network.trr.mode` 2) fell back without ECH |
| dohopen | opened | opened | kept |
| refuse | opened | opened | **their names went out in clear** |
| ownkey | opened | opened | kept |

- Firefox with the system's DNS now and then connected without ECH by itself, also
  without Snake's part (2 of 40 page loads with `none`, 3 of 24 with `strip`).
- `auto` for Chrome and Edge says nothing about encrypted DNS: in this lab they never
  used it in that mode. For Firefox it did.
- `refuse` and `ownkey` cost one more connection for each new connection with ECH to that
  outer name, and QUIC to the outer name has to be refused (the lab drops all QUIC).
- A program that does not trust Snake's certificate fails at every site behind the outer
  name, listed or not (`distrusting_program`). So only programs that are known to accept
  it may be answered that way.
- A site whose published key is old: the browser gets the new one from the site and tries
  once more. That try has to be let through, or Chrome and Edge give up.
- The front's real keys come from the front itself (`probe`), over TLS that its own
  certificate vouches for. Looking up the hidden name for them would show it to the
  system's DNS server.
- After a hello is sealed again, the ServerHello tells whether the site took it
  (`accepted`), a HelloRetryRequest (`hrr.example`) included.

Not tried: real sites and real DNS providers, macOS, Windows, Android, iOS, resumed
sessions with early data, and programs other than browsers.
