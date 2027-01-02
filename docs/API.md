# The helper's API

The apps and the `snake` command talk to the helper with HTTP and JSON over a
local socket. A program of yours can do the same:

```sh
curl --unix-socket /var/run/snake.sock http://snake/v1/status
```

The socket is the only lock: whoever may open it may do everything. It belongs to
one user, see [Files](COMMAND.md#files). On phones there is no socket. The app
calls the same API inside its own process (`Call` in package `mobile`).

- An error is a status code from 400 up with `{"error": "…"}`.
- The Go types behind each answer are in `daemon`, `shared/config` and
  `shared/inspect`. The comments there explain every field.
- This API is for the apps of the same project. It can change with any version.

Calls marked **C** are also open to a paired device that manages this computer
(`snake control`). All others work on this computer only.

## Routing

| Call | | What it does |
|---|---|---|
| `GET /v1/status` | C | Tunnels, totals, router, what this helper supports |
| `POST /v1/start`, `POST /v1/stop` | | Starts or stops routing. A stopped helper stays stopped after a restart |
| `POST /v1/restart` | | Ends the helper, so that the system starts it again |
| `POST /v1/pause` | C | Lets everything go directly: `{"minutes": N}`, 0 until resumed |
| `POST /v1/resume` | C | Ends the pause |
| `GET /v1/config` | C | The settings, with their `revision`. While routing is stopped there is one only if this device syncs its policies (see below), as they may change then too |
| `PUT /v1/config` | C | Replaces all settings. With `?revision=` it answers 409 if they changed since. Rules of a policy and its lists that contradict each other (version 2.1) are refused, and so is a rule that can never turn its policy on or off; with `?synced=1`, for what an app puts together from several devices, they are taken: what two rules contradict each other about is blocked (`against` in a record's `verdict`). See "What is only on this device" |
| `GET /v1/policies` | C | The policies' switches |
| `POST /v1/policies/{id}` | C | Switches one |
| `POST /v1/tunnels/{id}/restart` | C | Restarts a tunnel |
| `POST /v1/tunnels/{id}/check` | C | Does it answer, how fast, where does it come out |

On a computer whose routing is stopped, only these answer: start, stop, restart, the
status, the settings, the log, the DNS lists, extensions and the managed computers.
Every other call gets 503. On phones nearly all calls still answer then.

**What is only on this device.** A policy, folder, rule list, MITM list, extension,
profile or exit with `"only_here": true` stays out of iCloud, as does all that is in such a
folder. `rules_here` in a policy names rules that stay out, for example
`{"domains": ["a.com"]}`: each is also in the policy's own `domains`, `asns`, `cidrs`, `apps`,
`exclude_apps` or `mitm`, which is what counts. A rule for sites with several lines is one
text, with `\n` between them. The marks change nothing in how connections
go. A PUT of the settings that leaves marks out does not remove them, and what replaces a
marked thing or rule under a new name gets the mark too. To remove a mark, send
`"only_here_known": true` with all the marks that stay. It is never in an answer.

## Looking and testing

| Call | | What it does |
|---|---|---|
| `GET /v1/records` | C | The recent connections. In the `verdict` of one that a rule leads elsewhere, `redirect` is the place it was led to, `redirect_port` the port there if the rule names one, and `redirect_else` are the other places of the rule |
| `GET /v1/logs` | C | The helper's log |
| `POST /v1/test` | C | Where a connection would go |
| `POST /v1/lookup` | C | Asks DNS |
| `GET /v1/path` | C | The way that a policy (`?policy=`), exit (`?exit=`) or tunnel (`?tunnel=`) takes |
| `GET /v1/dns/lists`, `POST /v1/dns/lists` | C | The known encrypted DNS servers |

## Rules

| Call | | What it does |
|---|---|---|
| `POST /v1/rules/check` | C | Colors, mistakes and suggestions for a rule editor. Of a policy's text in version 2.1 it also checks the MITM rules, and `mitm` is how many of them open sites |
| `POST /v1/rules/format` | C | Rules in version 2 in the usual form |
| `POST /v1/rules/blocks` | C | The place blocks of a policy's text and whether each works on this device (`on`, `off`, `held`, `mitm_off`, `empty`), with what is lost by one that is off. `{}` gives those of all saved policies |
| `POST /v1/colours` | C | Colors for code in an editor. `type` is its content type: JavaScript, JSON, HTML, XML or CSS. Nothing is saved |
| `POST /v1/rules/convert` | C | Rules of version 1 in version 2, with notes on what differs. `lists` says that the policy uses rule lists. Nothing is saved |
| `POST /v1/rules/upgrade` | C | Rules of version 2 (`text`: of a policy, `tab`: of its MITM tab) as one text in version 2.1 with the same meaning, with notes on what differs. Nothing is saved. The policy then has this text as its `domains` and no `mitm` |
| `POST /v1/rules/newest` | C | A policy of any older version (`text`, `tab`, `apps`, `exclude_apps`, `lists`, `all_traffic`, `all_traffic_rules`, `rules_here`) as one text in version 2.2 with the same meaning, with notes on what differs. The policy then has nothing of that beside its text. With `lost` above 0 it is to stay as it is. Nothing is saved |
| `POST /v1/lists/read`, `POST /v1/lists/text` | C | Reads a rule list from text, and writes one |

## Router

| Call | | What it does |
|---|---|---|
| `POST /v1/home/check` | C | Looks for the router again now |
| `GET /v1/home/copies`, `POST /v1/home/copies` | C | The router's policies that can be copied, and those turned into policies of this device. Nothing is saved |
| `POST /v1/home/copies/icons` | C | The icons that the router asks for first |
| `GET /v1/follow`, `POST /v1/follow` | C | What is followed, and following a router's policies |
| `POST /v1/follow/stop` | C | Follows no more |
| `POST /v1/follow/tunnels` | C | Which tunnel here stands for one of the router's |
| `POST /v1/follow/edit` | C | Changes a followed policy on the router |
| `POST /v1/follow/own`, `POST /v1/follow/back` | C | Makes a followed policy one's own, and back |

## Snakey tunnels

| Call | | What it does |
|---|---|---|
| `POST /v1/snakey/import` | C | Makes a tunnel's settings from an invite. Nothing is saved |
| `GET /v1/snakey/pair/nearby` | C | Servers that wait for a device |
| `POST /v1/snakey/pair/join` | C | Joins one |
| `POST /v1/snakey/pair/join/{id}/answer` | C | Sends the icons |

## Snake Server

| Call | | What it does |
|---|---|---|
| `GET /v1/server`, `PUT /v1/server` | C | Its settings and state |
| `GET /v1/server/pair`, `POST /v1/server/pair` | C | Waits for a device |
| `POST /v1/server/pair/{id}/answer`, `POST /v1/server/pair/{id}/cancel` | C | Goes on with it, or stops |
| `POST /v1/server/openvpn/clients`, `DELETE /v1/server/openvpn/clients/{name}` | C | Adds or removes an OpenVPN device |
| `POST /v1/server/wireguard/clients`, `DELETE /v1/server/wireguard/clients/{name}` | C | Adds or removes a WireGuard device |

## Managing computers

| Call | | What it does |
|---|---|---|
| `GET /v1/control`, `PUT /v1/control` | | May others manage this computer |
| `DELETE /v1/control/controllers/{name}` | | Lets a device in no more |
| `GET /v1/control/pair`, `POST /v1/control/pair` | | Waits for a device |
| `POST /v1/control/pair/{id}/answer`, `POST /v1/control/pair/{id}/cancel` | | Goes on with it, or stops |
| `GET /v1/computers` | | The computers this one manages |
| `GET /v1/computers/nearby`, `POST /v1/computers/pair` | | Finds one, and pairs with it |
| `POST /v1/computers/pair/{id}/answer` | | Sends the icons |
| `PUT /v1/computers/{id}`, `DELETE /v1/computers/{id}` | | Changes or forgets one |
| `/v1/remote/{id}/{call...}` | | Sends any call marked C to that computer |

## Syncing through this computer

Other devices can leave what they share on a computer that is always on. They leave
it encrypted, and the computer has no key for it. This is off by default, and no app
shows it yet. It works while routing runs: when it is stopped or the computer sleeps,
the devices wait. Unlike the Snake Server, this does not keep the computer awake.

| Call | | What it does |
|---|---|---|
| `GET /v1/sync/home`, `PUT /v1/sync/home` | | May devices sync here (`{"on": true, "port": 7447}`, without `port` it is 7447), which ones do, and what is kept |
| `DELETE /v1/sync/home/devices/{name}` | | Lets a device in no more |
| `GET /v1/sync/home/pair`, `POST /v1/sync/home/pair` | | Waits for a device. Its icons are always entered, never compared |
| `POST /v1/sync/home/pair/{id}/answer`, `POST /v1/sync/home/pair/{id}/cancel` | | The second stops waiting. The first is refused: no icons are compared here |
| `POST /v1/sync/home/restore` | | Puts back an earlier copy: `{"tag": "…"}` |
| `POST /v1/sync/home/clear` | | Forgets what is kept, with its copies. The devices keep theirs |

The devices themselves use other calls, on TCP port 7447 (or the port set). Each is
known by its key, and these calls are all that it may do. They are described in
`shared/synchome/api.go`. With two of them a device hands its key over to another one:
the person enters icons once more, and this computer only passes on what the two say.

A device can make them from the local network. Away from home it can make them through
a Snakey or WireGuard tunnel to this computer's own server, at the same address as at
home if the tunnel carries that address, or at the server's own address in the tunnel.
The device needs both: to be let in by that server, and to be paired for syncing.
An OpenVPN tunnel does not work for this. Pairing is only done on the local network, and
managing this computer does not work through its tunnels.

## Syncing this device's policies

A Windows, Linux or Android device can keep its policies the same as those of the
person's other devices through such a computer. It does nothing until it is paired with
one, and no released app shows it yet. These calls also work while routing is stopped. On iPhone
and iPad they are not there: those sync through iCloud. A Mac does that too, but it can
be a link between iCloud and the home device: see below.

| Call | | What it does |
|---|---|---|
| `GET /v1/sync` | | How it goes: `homesync.View` in `shared/homesync`, with the `revision` of this device's settings once it syncs, also while routing is stopped. The calls below answer with it too, unless something else is said |
| `PUT /v1/sync` | | `{"on": false}` switches it off for now. `{"addr": "…"}` says where the home device is now |
| `DELETE /v1/sync` | | Ends it on this device. The policies stay, but the key goes: if no other device has it, what is at the home device cannot be opened any more. A computer that is its own home device leaves its list, unless routing is stopped |
| `POST /v1/sync/now` | | Syncs at once. A problem is in the answer |
| `POST /v1/sync/anew` | | Puts what is on this device in the place of what it cannot open. The other devices then need this one's key |
| `PUT /v1/sync/switches` | | `{"own": true}`: which policies are on is up to this device from now on (`own_switches` in the state). `{"own": false}`: it is as on the other devices again. That syncs first, so it fails while the home device cannot be reached or the sync is off. If that changes something here, nothing happens yet, and the answer has the `changes`. Sent back as `agreed`, they are made, unless there are others by then |
| `PUT /v1/sync/dns` | | The same for the settings for encrypted DNS of the whole device (`own_dns`). Where they are not the same as those of the other devices, the answer to `{"own": false}` has `differs`, and nothing happens before the call says which ones all devices should have: `"which": "here"` or `"there"` |
| `GET /v1/sync/items` | | What can be only on this device, and whether it is (`items`), and policies whose changes here do not go to the other devices because of that (`waits`, with why): `KeptHere` in `shared/policysync/keep.go` |
| `PUT /v1/sync/items` | | `{"kind": "policy", "id": "3", "here": true}`: this is only on this device from now on, and `{"here": false}`: it is on all devices again. `kind` is `policy`, `profile`, `folder`, `list`, `mitm_list`, `extension` or `exit`. `id` is the id of a policy, profile or exit, else the name. A folder counts with all in it. If the person has to say something first, nothing happens yet, and the answer has `ask`: `keep` (the other devices have it: `"answer": "keep"` leaves it there, `"remove"` takes it from them, unless policies of theirs use it: `used_by`), `which` (it is not the same there: `"share"` gives them this one, but not what only this device has in the folder (`alone`); `"take"` takes theirs with the next round, and what is changed here until then is lost; `"both"` keeps both if `both` is set) or `inside` (a folder with things that they never had, `alone`: `"share_all"` gives them those too, `"share"` does not). It goes by what the last round knew, so it also works while the home device cannot be reached. The mark is `only_here` in the settings |
| `PUT /v1/sync/tunnels` | | `{"on": true}`: this device has the tunnels that are saved for all devices, with their keys (`tunnels` in the state). `{"on": false}`: no more, but every device keeps the ones that it has. With `"remove": true` they are taken from the home device, which ends it on all devices, also if it is off here already |
| `POST /v1/sync/tunnels/save` | | `{"tunnels": ["id"], "on": true}` saves tunnels of this device for all devices, with their keys, and switches the above on. `"on": false` takes them out |
| `PUT /v1/sync/tunnels/share` | | `{"exit": "uid", "share": "all"}`: which tunnels of an exit the devices share: `saved` (those that are saved for all devices), `own` (each device chooses) or `all` (the whole list, by name also what is not saved). `"save": ["id"]` also saves these for all devices: no key goes there by `share` alone |
| `POST /v1/sync/tunnels/use` | | `{"tunnel": "id", "missing": "id"}`: a tunnel of this device takes the place of one that its exits lack (`missing` in the settings), from now on |
| `POST /v1/sync/notes/clear` | | The person has seen the notes |
| `GET /v1/sync/nearby`, `POST /v1/sync/pair` | | Finds a home device that waits for a device, and pairs with it: `{"where": "address", "name": "this device"}`. With the same one again the key stays. For another one, `DELETE /v1/sync` comes first |
| `POST /v1/sync/here` | | This computer is the home device itself: it lets itself in, without icons. `{"name": "this device"}`. The state then has `here`. Routing has to run |
| `POST /v1/sync/pair/{id}/answer` | | Sends the icons that the person entered. Wrong ones: `{"error"}` |
| `GET /v1/sync/key/give`, `POST /v1/sync/key/give` | | Hands this device's key over to another one: the answer has the icons to enter there |
| `POST /v1/sync/key/give/{id}/answer`, `POST /v1/sync/key/give/{id}/cancel` | | The second stops it. The first is refused: no icons are compared here |
| `POST /v1/sync/key/take`, `POST /v1/sync/key/take/{id}/answer` | | Takes the key from the device that hands it over (`key_from` in the state), with its icons |

Away from home it goes through a Snakey or WireGuard tunnel of this device that ends at
the home device, if a policy uses that tunnel and routing runs.

Once a device syncs, its settings can change at any time, also while routing is stopped.
So an app that saves them names the `revision` that it read. Without it, a save deletes
what came meanwhile, here and then on the other devices.

### A Mac as a link to iCloud

A Mac can join what is in iCloud with what is at the home device, so that all of the
person's devices share the same. Its helper has the calls above, but leaves the Mac's
settings to iCloud: there is no `revision` and no `POST /v1/sync/anew`, and
`POST /v1/sync/now` only asks how the home device's document is. Only the app reaches
iCloud, so it begins each round.

Several Macs can do this side by side: both documents have a history that says which
change each part comes from. An older app that writes to iCloud takes that history out.
Then only the Mac that joined last goes on, which gives it a history again. For another
Mac `needs` is `link`, with the `link_name` of the one that goes on, until it joins once
the history is back. Without a `link_name` there is no such Mac, for example because it was
disconnected, and nothing goes on until the person chooses one.

| Call | | What it does |
|---|---|---|
| `PUT /v1/sync/link` | | This Mac is the one that goes on in that case, and the first one if there was none yet. `{"over": "name"}` names the one whose place it takes (`link_name`), `""` if there is none. Policies that were removed lately can then come back |
| `POST /v1/sync/link/join` | | `{"doc": {…}, "saved": ["id"]}` is the document in iCloud, not encrypted, and the ids of the tunnels that are saved there. The app has to say these, also when there are none, as it alone can open them. The answer is the state, with `joined` if it went through. The home device then has the result. If iCloud lacks something, `doc` is what it should have, and `version` names that. `"anew": true` also replaces what this Mac cannot open at the home device |
| `POST /v1/sync/link/arrived` | | `{"version": "…"}`: iCloud has that document now |

The app joins once something is in iCloud, after each change there, and while the state has `waiting`. If iCloud
changed before the app could write there, it joins again with what is there then.
Tunnels that are saved in iCloud do not go to the home device, and those that the other
devices save there do not go to iCloud. An exit names the ones in iCloud on both sides. In iCloud it only
says that another device has tunnels of its own there, unless the person chose that all devices share the
whole list of that exit.
`DELETE /v1/sync` also ends the link at the home device, if that can be reached.

## HTTPS interception

What these calls show can hold passwords. It stays in memory, or for large bodies
in private files that are deleted again, and never goes into the log.
The newest 200 requests are kept in memory, with their full address and how they
went, also while no app shows them. With `mitm.only_watched` they are noted only
while one asks for them, and setting it removes those that no rule matched. Headers
and bodies are kept only after `PUT /v1/mitm/live` with `{"content":true}`, until
it is switched off or nobody looked for 10 minutes.

From version 2.1 of the rules on, a policy's MITM rules stand in its `domains`, in
`@place mitm { }`, and its `mitm` is empty; its rule lists can have some too. An app that
saves a policy which now uses the MITM rules of a list, or other ones in it, asks the
person first, and saves it with `mitm_held` as long as they have not said yes.
`mitm_agreed` is what goes on meanwhile: there `texts` has those of the policy's text and
its lists from before that have MITM rules, or all of them, and an app sends them back as
they are. An app that only says `"mitm_held": true` need not know any of this: the helper
fills in what the policy had before, and has nothing wait where its MITM rules, content
rules and redirects are those that the person agreed to, so read the settings again after
that. With `"mitm_agreed": null` nothing goes on meanwhile. To say yes, send `"mitm_held":
false`. What `POST /v1/lists/read` gives says with `mitm` how many rules of a list open
sites. In settings that a managing computer sends, all of this has to be as it was.

A `redirect:` rule that a followed router changes has the policy's interception
rules wait for the person's yes. With `mitm.accept_incoming` it is used at once, as
the apps then do with rules from other devices and new versions of lists. What waits
already goes on waiting. Rules still wait where a managing computer changed the
`redirect:` rule or the router's policies, or had this device follow the router, and
where the router now uses a policy's number for another one. A router that a managing
computer had a part in is trusted again once you stop following it and follow it anew
on the device itself. What such a computer did before this setting existed is not known,
so do that too if you are not sure.

| Call | | What it does |
|---|---|---|
| `GET /v1/mitm` | C | Its state |
| `GET /v1/mitm/ca` | C | The certificate to trust. Never its private key |
| `POST /v1/mitm/ca` | | Makes a new certificate |
| `POST /v1/mitm/needs` | C | Which sites of a policy need interception |
| `POST /v1/mitm/fake` | | Reads or writes a `fake:` rule for a form |
| `POST /v1/mitm/lists/read`, `POST /v1/mitm/lists/text` | | Reads a list of sites from text, and writes one |
| `DELETE /v1/mitm/passed` | | Tries the apps again that refused the certificate |
| `GET /v1/mitm/live`, `PUT /v1/mitm/live`, `DELETE /v1/mitm/live` | | The live viewer: what is new, its switch, clear |
| `GET /v1/mitm/live/{id}`, `GET /v1/mitm/live/{id}/body`, `GET /v1/mitm/live/{id}/messages/{n}` | | One request, a body, a WebSocket message |
| `PUT /v1/mitm/hold` | | Which requests wait for you |
| `GET /v1/mitm/live/{id}/request`, `POST /v1/mitm/live/{id}/go` | | A request to edit, and letting it go |
| `GET /v1/mitm/live/{id}/answer`, `POST /v1/mitm/live/{id}/answer` | | The same for the site's answer |
| `POST /v1/mitm/send` | | Sends a request again |
| `GET /v1/mitm/live/{id}/curl`, `GET /v1/mitm/har` | | A request as a curl command; requests as a HAR file |
| `POST /v1/mitm/rule`, `POST /v1/mitm/try` | | Makes a rule from a request, and shows what rules would have done |

## Extensions

| Call | | What it does |
|---|---|---|
| `GET /v1/extensions` | | All of them, and whether they may run |
| `GET /v1/extensions/{name}/lines` | | The code, with what changed since it was allowed |
| `POST /v1/extensions/{name}/allow`, `DELETE /v1/extensions/{name}/allow` | | Allows exactly this code to run, or no more. With `"watch": true` it only [watches](../RULES.md#extensions): its log says what it would have done |
| `GET /v1/extensions/{name}/log`, `DELETE /v1/extensions/{name}/log` | | What it logged |
| `GET /v1/extensions/{name}/storage`, `DELETE /v1/extensions/{name}/storage` | | What it stored |
| `POST /v1/extensions/cloud` | | Brings its storage together with the one in iCloud |
| `POST /v1/extensions/check`, `POST /v1/extensions/try` | | Checks code, and tries it without any effect |
| `POST /v1/extensions/test` | | `{"code", "tests"}`: runs tests of the code without any effect, see [below](#test-an-extension) |

### Test an extension

The tests are a script too: [RULES.md](../RULES.md#test-an-extension) says how to write
it. The call takes 13 seconds at most. One runs at a time: another gets an `error` of the
kind `busy` at once.

```json
{"tests": [
  {"name": "blocks ads", "passed": true},
  {"name": "leaves pages alone", "passed": false, "message": "expected \"a\", got \"b\"",
   "line": 7, "column": 3, "log": ["what the test and the extension wrote"]}
]}
```

If nothing could run, `tests` is empty and `error` says why: `{"kind", "message", "line",
"column"}`. With `"in_code": true` the error is in the extension's code, else in the
tests. The answer has status 200 in each of these cases, also when tests fail.

## Browser

| Call | | What it does |
|---|---|---|
| `POST /v1/browser` | | The one call that Snake's browser extension reaches: how a site goes, add it to a policy, pause |
| `GET /v1/browser/pages`, `DELETE /v1/browser/pages`, `GET /v1/browser/pages/{id}` | | The pages that a browser told about, for the activity list |
