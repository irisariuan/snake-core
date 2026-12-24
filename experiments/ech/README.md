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
