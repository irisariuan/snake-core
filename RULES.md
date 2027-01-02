# Rules of Snake: the words and the commands

What each part of a rule is called, and every command, option and pattern
there is. The names of the product itself (Snake Client, Snake Server, Snakey)
are in the [glossary of snake-app](https://github.com/irisariuan/snake-app/blob/main/GLOSSARY.md).

This is version 1 of the rules. A policy can use version 2 instead: see
[Two versions](#two-versions).

1. [The parts of a rule](#the-parts-of-a-rule)
2. [Sites, addresses and apps](#sites-addresses-and-apps)
3. [Policy rules](#policy-rules)
4. [MITM rules](#mitm-rules)
5. [Where each rule works](#where-each-rule-works)
6. [Easy to mix up](#easy-to-mix-up)
7. [Two versions](#two-versions)

## The parts of a rule

```
 A policy rule

   drop[type=pretend]:ads.example.com   # no ads
   ──┬─ ─────┬──────  ───────┬───────   ────┬───
  command  option          site          comment


 A MITM rule

   replace[in=download]:example.com/news;text:old;to:"new text"
   ───┬─── ─────┬─────  ─────┬───── ──┬─ ───┬──── ──────┬──────
   command   option        site     path   part        part
                                         text: old   to: new text
                                         name  value name  value
```

| Name | What it is | Example |
|---|---|---|
| **Rule** | One instruction. Usually one line; a rule with open parentheses or an `if:` can take several. | `drop:ads.example.com` |
| **Policy rule** | A rule in a policy's rules. It decides where a connection goes. | `asn:13335` |
| **MITM rule** | A rule in a policy's MITM tab. It decides which sites HTTPS interception opens, and what happens to what is inside. | `record:example.com` |
| **Rule list** | Policy rules under one name that several policies can use. | a `.rules` file |
| **Command** | The word in front that says what to do, with its colon. A rule without one means "take this site" (policy) or "open this site" (MITM). | `drop:` |
| **Option** | A setting of the command, in brackets: a name, `=` and a value. | `[ttl=10m]` |
| **Target** | What the rule is about: a site, an address, a network or an app. | `example.com` |
| **Path** | What stands behind the site's name, from the `/` on. In MITM rules only. | `/news` |
| **Part** | What follows the target: `;`, a name, `:` and a value. | `;to:new` |
| **Value** | What stands behind the `=` of an option or the `:` of a part. | `10m` |
| **Exclusion** | A rule with `!` in front. It leaves its target out. | `!bank.example` |
| **Expression** | Several sites joined with `or:( )`, `and:( )` and `not:`. | `or:(a.example, b.example)` |
| **Condition** | The expression behind `if:`. | `if:a.example` |
| **Branch** | `then:`, `else:` or `finally:`, with an action. | `then:drop:b.example` |
| **Action** | The `route:` or `drop:` in a branch, with its options and sites. | `route:b.example` |
| **Session** | What Snake remembers for one device and one address, for a time. | made by `route:`, `if:`, `drop[ttl=…]:` and, on a router, `session:` |
| **Tag** | A name you give to an app, for use in site rules. | `app[tag=web]` |
| **Comment** | Text for people, behind `#`. See below for where it can stand. | `# no ads` |

A comment can always stand on a line of its own. Behind a site or an address it
needs a space before the `#`. Behind an app rule or a regular expression, give
it its own line: there it could become part of the rule. In a MITM rule with a
text, it can only follow a value in quotation marks.

## Sites, addresses and apps

### Sites

A site is a name or a pattern for names. This is the same everywhere: alone,
behind a command, in an expression and in MITM rules.

<!-- check: policy -->

| Write | Called | It means |
|---|---|---|
| `example.com` | plain name | the name and everything below it |
| `=example.com` | exact name | only this name |
| `.example.com` | subdomains | only what is below it |
| `*.example.com` | wildcard | `*` is any text up to the next dot |
| `**.example.com` | wildcard | `**` is any text, dots too |
| `cdn-?.example.com` | wildcard | `?` is one character, not a dot |
| `~ads` | keyword | every name that contains "ads" |
| `(a.example\|b.example)` | group | each of these names. In MITM rules a name without a dot cannot be one of them |
| `=(www\|api).example.com` | group | the same for a part of a name: `=www.example.com` and `=api.example.com` |
| `/^cdn\d+\./` | regular expression | every name that it matches |
| `re:^cdn\d+\.` | regular expression | the same, but not inside an expression |
| `!example.com` | exclusion | leave it out; works with every form above |

**Groups.** `(` `|` `)` can stand anywhere in a name, several times too, and
with every form above but regular expressions. One rule can stand for up to 100
names, and an expression for 1000. Between the names stands `|`, never a comma: `(a.example, b.example)` is
an [expression](#expressions) in which both have to hold.

Capital letters make no difference. A single word such as `com` is refused
because it would take everything that ends in it.

### Addresses and networks

For policy rules only.

<!-- check: policy -->

| Write | Called | It means |
|---|---|---|
| `cidr:203.0.113.0/24` | address range | every address in the range |
| `ip:203.0.113.9` | address | this one address |
| `asn:13335`, `asn:AS13335` | network | every address of the network with this number |
| `!cidr:203.0.113.0/24`, `!ip:203.0.113.9` | exclusion | leave the address or range out (apps only) |

In the apps the word can be left out: `203.0.113.9`. Behind `drop:` it is
needed: write `drop:ip:203.0.113.9`. There is no exclusion for a network.

### Apps

An app rule says whose traffic the policy takes. For the Snake Apps only: a
router does not know which app a connection is from.

<!-- check: policy -->

| Write | It means |
|---|---|
| `app:/Applications/Safari.app` | what is at this path, and inside it |
| `app:name:curl`, `app:curl` | a program with this file name, in any folder |
| `app:id:com.android.chrome` | the app with this package id (Android only) |
| `app:folder:/Users/me/Tools` | every program inside the folder |
| `app:exact:/usr/bin/curl` | only this file |
| `app:where:/Users/*/Downloads/**` | a pattern for the whole path; also `~text` and `re:…` |
| `app:pid:4321` | the program with this process number, while it runs |
| `app:device:phone` | a device connected to this computer's Snake Server |
| `app:children:name:code` | the app and every program it starts |
| `app:children[depth=2]:name:code` | the same, only two steps down |
| `!app:name:curl` | leave this app out |

`name:` and `device:` take `=`, `*`, `?`, `~` and `/…/` as sites do, but `*`
and `?` also stand for dots, and a plain word is the whole name.

**Rules for one app only.** Give the app a tag, then use the tag in front of
the site:

<!-- check: policy -->

| Write | It means |
|---|---|
| `app[tag=web]:/Applications/Safari.app` | the policy takes the whole app, and the app has the tag `web` |
| `app[tag=web;route=false]:/Applications/Safari.app` | only gives the tag: the policy takes nothing but its site rules |
| `app[tag=web]:example.com` | this site, for the apps with the tag |
| `app:(name:curl):example.com` | this site, for the app in parentheses |
| `app[tag=web]:drop:example.com` | commands go behind the app |

`if:`, `route:`, `drop:asn:` and `drop` with a time cannot be for one app.

| Option | Goes with | Values | What it says |
|---|---|---|---|
| `tag=` | `app` | one name | the tag; several apps can have the same |
| `route=` | `app` | `true`, `false` | `false`: this line only gives the tag. It needs `tag=` |
| `depth=` | `children` | a number from 1 | how many steps down; every program in between is one |

## Policy rules

`COMMAND[option;option]:TARGET`. Options are separated by `;` or `,`.

### Commands

<!-- check: policy -->

| Command | What it does | Example |
|---|---|---|
| (none) | sends the site where the policy says | `example.com` |
| `!` | leaves the site out of this policy | `!bank.example` |
| `drop:` | blocks connections to it | `drop:ads.example.com` |
| `session:` | on a router, sends it only for the device that looked it up | `session:cdn.example` |
| `route:` | as `session:`, and takes an expression | `route:and:(~cdn, not:bank.example)` |
| `if:` | does something depending on which sites are open | `if:a.example;then:drop:b.example` |
| `redirect:` | connects to another site or address instead | `redirect:old.example;to:new.example` |
| `extension:` | asks a script of your own (see [Extensions](#extensions)) | `extension:work-hours` |

- `drop:` takes everything: a site, an expression, `asn:`, `cidr:` and `ip:`.
- `redirect:` takes a site or an address, with one name or one address behind
  `to:`. The app does not notice, and a secure site needs a certificate for the
  old name. With HTTPS interception on for the old name Snake makes that one, and
  asks the new server for the new name. Without it, also for an app that does not
  accept Snake's certificate, the server is asked for the old one, and may even
  have that very site. `redirect[mode=connect]:` is the same rule. `mode=browser` is
  gone: a rule that still has it blocks its site. To send a browser to another
  site, answer with a `fake:` rule.
  Snake's own certificate can stand in for the old name: with HTTPS
  interception on, the sites of a policy's `redirect:` rules are opened by
  themselves while “Intercept Sites That Need It” is on in its MITM tab. A
  `!site` there still leaves a site out.
  With interception on, browsers are told not to keep the answers of a server that
  is asked for the new name, so that none of them outlives the rule. A server with a
  certificate for the old name counts as the old site, and its answers may be kept.
  What a browser kept before stays until you delete the site's data there.
  The same goes for `http://` pages, which need no certificate: with interception
  on for the old name, the new server is asked for the new name. Nothing proves
  there who the server is. One that knows only the old name needs an address
  behind `to:`, or a `!site` line in the MITM tab.

- `extension:NAME` takes the connection when the extension says yes, and
  `extension:NAME;is:WORD` when it answers with this word. It never chooses the
  way itself. Its answer `"block"` blocks.

### Which rule wins

Policies are asked from top to bottom. Within a policy, the first kind of rule
that fits wins, whatever the order of the lines:

```
 !          leave it out, the next policy is asked
  │ no
 drop:   drop[ttl=…]:   a drop: branch of an if:     block it
  │ no
 extension:, when it answers "block"       block it
  │ no
 redirect:                                connect somewhere else
  │ no
 session:   route:   a route: branch of an if:    send it, for this device
  │ no
 a plain site, address or network          send it where the policy says
 or extension:, when it says yes
```

If several `if:`, `route:` and `drop[ttl=…]:` rules fit one lookup, they are
applied from top to bottom and the last one counts. A plain `drop:` comes
before all of them.

### Expressions

They go behind `drop:`, `route:`, `if:` and in branches. Only sites go in them.

<!-- check: policy -->

| Write | It means |
|---|---|
| `drop:or:(a.example, b.example)` | any of them |
| `drop:and:(~ads, not:ok.example)` | all of these hold |
| `drop:not:ok.example` | everything but this |
| `route:(~cdn, not:ok.example)` | the same as `and:( )` |
| `drop:(a.example\|b.example)` | a [group](#sites): the same as `or:( )` with these names |

### If, then, else

<!-- check: policy -->

```
if:or:(video.example, music.example);
then:route[ttl=10m]:**.cdn.example;
else:drop:**.cdn.example;
finally:route:help.example
```

| Word | It means |
|---|---|
| `if:` | the condition: the device has a connection to one of these sites |
| `then:` | what to do while it holds |
| `else:` | what to do while it does not (can be left out) |
| `finally:` | what to do either way, for sites the branch before it does not have (can be left out) |

### Options

| Option | Goes with | Values | What it says |
|---|---|---|---|
| `type=` | `drop` | `reject`, `pretend` | what the app sees: refused at once, or a connection that never answers. Without it the policy decides. |
| `blockDNS=` | `drop` | `true`, `false` | also answer the lookup with "no such name" |
| `matchReverseDNS=` | `route` | `true`, `false` | also match an address nobody looked up, by its reverse DNS name |
| `ttl=` | `session`, `route`, `drop` | `90s`, `10m`, `1h`, `-1` | how long the session lasts: 10 seconds to 7 days, or `-1` for no end (not for `session`) |
| `set=` | `route`, `drop` with `ttl=-1` | `on`, `off`, `toggle` | what a lookup does to the session |
| `onlookup=` | `session`, `route`, `drop` | `true`, `false` | count the time from the lookup, not from the last connection |
| `share=` | `session`, `route`, `drop` | `global`, a device or a group | who else gets the session. A device of this computer's Snake Server by its name (one without a name by its address); a group on a router only |
| `mode=` | `redirect` | `connect` | see `redirect:` above |
| `onfail=` | `extension` | `block` | an extension that gives no answer blocks |

<!-- check: policy -->

| Example | It means |
|---|---|
| `drop[type=pretend]:ads.example.com` | blocked, but the app thinks it is connected |
| `drop[blockDNS=true]:ads.example.com` | blocked, and the name is not looked up |
| `route[matchReverseDNS=true]:**.example.com` | also addresses without a lookup |
| `session[ttl=10m;onlookup=true]:cdn.example` | for ten minutes after the lookup |
| `drop[ttl=-1;set=toggle]:switch.example` | each lookup switches the block on or off |

`ttl=`, `set=`, `onlookup=` and `share=` make a `drop:` rule one that blocks
only for the device that looked the name up. `type=` and `blockDNS=` do not.

- **What is open stays open.** `if:` and a new `drop:` with `ttl=` count for
  connections made after them. Only a changed `redirect:` ends the connections it
  leads elsewhere. A `drop` in [Hiss](#two-versions) ends them from version 2.2 on.
- **`drop:` with an expression** also looks at the names a site is an alias of.
- **`blockDNS=`** stops lookups only. An app that still has an old address can
  connect to it later, once Snake has forgotten that name.
- **`matchReverseDNS=`** never asks about private addresses, and needs a tunnel
  of the policy to ask through. For a policy that a router carries, write the
  rule on the router.
- **`redirect:`** cannot lead to the device itself. Where it leads is not
  redirected again, so two sites can be swapped. Only the name the app asked for
  counts, not what it is an alias of. Both names have the same addresses then,
  so a connection that says neither name goes by the redirected one.

In the apps, `session:` is the same as the site alone, and its options do
nothing.

### Lines of a rule list

`@name`, `@description` and `@source` at the start of a line describe a list.
`redirect:` is refused in a list that comes from elsewhere.

## MITM rules

`COMMAND[option;option]:SITE/path;part:VALUE`. Options are separated by `;`
only. They work while HTTPS interception is on, also for `http://` pages of the
same sites. What is looked for in the address (`part=url`) sees those begin with
`http://`. A `fake:` rule answers there only while the site can be reached. A
program that asks the server as a proxy (`GET http://example.com/`) is left alone,
and one that ends its side of the connection before the answer may get none.

### Commands

<!-- check: mitm -->

| Example | What it does |
|---|---|
| `example.com` | opens the site, so that its traffic can be seen |
| `!bank.example` | never opens it, whatever other rules say |
| `drop:example.com/ads` | blocks every request to this path and below |
| `drop:example.com;text:secret` | blocks what contains the text |
| `record:example.com;text:token` | marks what contains the text in the live traffic |
| `replace:example.com;text:old;to:new` | puts another text in its place |
| `remove:example.com;text:old` | takes the text out |
| `fake[status=404]:example.com/api;body:"not here"` | Snake answers, the site gets nothing |
| `drop:(a.example\|b.example)/ads` | for several sites; the path goes behind the parentheses |
| `*` | opens every site that this policy's own rules name (see below) |
| `**` | opens every site there is |
| `replace:*;text:old;to:new` | `*` behind a command: every site that other rules open |
| `drop:**/ads` | `**` behind a command: every site there is |

**`*` alone on a line** opens the sites in the policy's rules, those of its rule
lists too, so that you need not list them again. These are the sites it takes,
also by `route:`, `session:` and `redirect:`. It leaves out what the policy
blocks (`drop:`), what stands behind `!` or only behind `if:`, and addresses and
networks. Where the policy has no rule for a site, or takes all traffic without looking at
its rules, `*` opens nothing. When its rules change, or a rule list is
updated, `*` changes with them. A line with
`!` wins, and so does one that names a site. In the list of a router for what no
policy takes, there are no such rules: `*` is every site there.

Before, `*` and `**` were both every site. When Snake is updated it writes `**`
for each `*` that was saved, so that nothing changes; a list from an address is
read as it is written there.

A command that names a site also opens it, and one with `**` opens every site: apps
that do not accept Snake's certificate may then fail to connect. `!` still leaves
sites out. One with `*` opens none. `drop:`, `record:` and `fake:`
without `;text:` are for every request. A `drop:` rule comes before a `fake:`
one, and of several `fake:` rules the first that fits counts. On a router the
name of a faked site must have an address; the site may be down.

**Paths.** Every command takes a path behind the site:

<!-- check: mitm -->

| Example | Paths it is for |
|---|---|
| `drop:example.com/ads` | `/ads` and all below it, not `/adsense` |
| `drop:example.com/ads*` | all that begin like this, `/adsense` too |
| `drop:example.com/a/*/b` | `/a/x/b` and all below it. `*` is any text up to the next `/`, so not `/a/x/y/b` |
| `drop:example.com/a/**/b` | `/a/x/b` and `/a/x/y/b` too: `**` is any text, with `/` in it. Not `/a/b` |
| `drop:example.com/**.js` | every path with a part that ends in `.js` |

At the end of a path `*` and `**` mean the same: any text. A path has at most 8
of them.

More commands:

<!-- check: mitm -->

| Example | What it does |
|---|---|
| `append:example.com;body:"<p>hi</p>"` | adds a text at the end |
| `header:example.com;set:"User-Agent: Test"` | sets a header; `add:` adds one more |
| `header:example.com;delete:Cookie` | takes a header out |
| `rewrite:example.com/v1;to:/v2` | asks the site for `/v2/a?id=1` when the app asks for `/v1/a?id=1` |
| `slow[delay=2s;speed=50KB]:example.com/video` | waits, and limits the speed |
| `replace:example.com;field:user.name;to:Bob` | changes one field of JSON |
| `remove:example.com;field:ads` | takes a field out |
| `append:example.com;field:user.tags;value:new` | adds to a list, or adds a field |

`rewrite:` changes the start of a path, on the same site or
[on another one](#rewrite-to-another-site). What is behind the old path, and the
`?` with what follows, stay as they are. The app keeps the old address, but
links and cookies in the answer can name the new path.

<!-- check: mitm -->

| Example | The app asks for | The site gets |
|---|---|---|
| `rewrite:example.com/v1;to:/v2` | `/v1`, `/v1/a` (not `/v10`) | `/v2`, `/v2/a` |
| `rewrite:example.com/old*;to:/new*` | `/old`, `/old-a`, `/old/a` | `/new`, `/new-a`, `/new/a` |
| `rewrite:example.com/a/*/b;to:/c/*/d` | `/a/x/b`, `/a/x/b/1` | `/c/x/d`, `/c/x/d/1` |
| `rewrite:example.com/a/*/b;to:/c` | `/a/x/b/1` | `/c/1` |
| `rewrite:example.com;to:/test` | `/a` | `/test/a` |
| `rewrite:example.com/app;to:/` | `/app/a` | `/a` |

The new path has the same `*` and `**` as the old one, in the same order, and each
keeps its text; or it has none of those in front of the end. A `*` at the end goes
with a `*` at the end.

Of several `rewrite:` rules the first that fits counts. All rules are chosen by
the path that the app asked for: a rule for `example.com/v2` is not for a request
that came from `/v1`. Only a text that is looked for in the address (`;text:`)
is compared with the new one, by rules below the `rewrite:` rule and by `fake:`.

#### Protobuf and gRPC

Protobuf holds numbers in place of names, so `field:` takes the numbers that the
Activity page shows for such a body. It works in Protobuf bodies, in every
message of a gRPC, gRPC-Web or Connect stream, and with `part=message` in
WebSocket messages that hold Protobuf.

<!-- check: mitm -->

| Example | What it does |
|---|---|
| `replace:example.com;field:1.2;to:Bob` | changes field 2 inside every field 1 |
| `replace:example.com;field:1[0].2;to:Bob` | the same, only in the first field 1 |
| `remove:example.com;field:4` | takes every field 4 out |
| `append:example.com;field:3;value:new` | adds one more field 3 |

- `to:` and `value:` take a text, a number, `true` or `false`. A field keeps its
  kind: a text cannot be put where a number is, nor a number where bytes are, and
  an inner message cannot be replaced as a whole. Such a rule changes nothing.
- A list of numbers that is packed into one field cannot be changed by a rule.
  Change it by hand in a paused request.
- `text:` never looks into Protobuf. A message over 1 MB is not changed, nor is
  one in a stream that is compressed with anything but gzip or deflate.
- What is a text, a number or an inner message is a guess, as Protobuf does not
  say it. A rule goes by the same guess as the Activity page.

#### Rewrite to another site

With a site in front of the new path, the request goes to that site instead:

<!-- check: mitm -->

| Example | The app asks for | Snake asks |
|---|---|---|
| `rewrite:example.com/v1;to:example.net/v2` | `example.com/v1/a?id=1` | `example.net/v2/a?id=1` |
| `rewrite:example.com/img;to:example.net` | `example.com/img/a.png` | `example.net/a.png` |

All other paths stay with `example.com`. (`redirect:` in a policy leads a whole
site elsewhere, with its cookies.)

- **Not sent:** cookies, `Authorization` and other headers that hold a login. The
  rest is sent as it is: the `?` part, the body, and any other header. A `header:`
  rule can add what the other site needs.
- **Not taken from the answer:** cookies, and what else would count for all of
  `example.com`. A redirect in the answer that stays below `/v2` leads to `/v1`
  again, unless the old path has a `*` in the middle that the new one leaves out;
  any other one names `example.net`. The app is told not to keep the answer.
- **The way:** the tunnel, kill switch and DNS of the policy that has the
  connection to `example.com`. If that goes out without a tunnel, or if the
  tunnel does not work and there is no kill switch, the request goes as the
  app's own connection to `example.net` would. What your policies block stays
  blocked.
- Lead to the site that is to answer, not to one that a `redirect:` rule of your
  own leads elsewhere: such a request can fail.
- `example.net` has to prove with its own certificate who it is, on port 443, also
  when the app asked `example.com` with `http://`.
- `example.com` has to be reachable too, since the app connects to it first.
- To the app the answer comes from `example.com`: a page or script from the other
  site can do what one of `example.com` can. Lead only to sites you trust.

### Shared lists of MITM rules

Several policies can use one list of MITM rules. Its lines count as if they
stood behind the policy's own, and `!` in one of them leaves a site alone
whatever the others say. A list is a text with one rule per line; `@name`,
`@description` and `@source` at the start of a line describe it. It can come
from a web address. When that has something else later, the new rules wait for
your OK, unless **Accept Incoming MITM Rules** is on in the settings of the Snake
app. `extension:` is refused in a list, and a list from elsewhere is not used at all
when a line that leaves a site alone cannot be read.

### Extensions

An extension is a small JavaScript file that you write in Snake. A policy rule
asks its function `connection`, a MITM rule its functions `request` and
`answer`, or `websocket`. It has little time and memory, no files, and nothing else that it does
not [ask for](#what-an-extension-can-ask-for).

<!-- check: mitm -->

| Example | What it does |
|---|---|
| `extension:example.com;run:clean-up` | the extension `clean-up` looks at each request and answer |
| `extension[in=download]:example.com/api;run:clean-up` | only at answers from this path |
| `extension[part=message]:example.com;run:chat` | at the messages of its WebSockets, and at nothing else |
| `extension[onfail=block]:example.com;run:guard` | what the extension gives no answer for is blocked |

```js
function connection(c) {           // c: names, address, port, app, hour, weekday, ...
  return c.weekday > 0 && c.weekday < 6 && c.hour >= 9 && c.hour < 17;
}
function request(r) {              // r: url, method, headers, body
  delete r.headers["x-tracking"];  // names are in lower case
  if (r.url.includes("/ads")) return "block";
  if (r.url.endsWith("/me")) return reply({ status: 200, body: "{}" });
}
function answer(a) {               // a: url, method, status, headers, body
  if (a.body !== null) a.body = a.body.replace("old", "new");
}
function websocket(m) {            // m: url, sent (true: by the app), text
  if (m.text === null) return;     // not text, or too long
  if (!m.sent && m.text.includes("\"ad\"")) return "block";
  m.text = m.text.replace("old", "new");
}
```

A function returns nothing (what it changed counts), `"block"`, or for a
request `reply(...)`, which answers in the site's place. It cannot lead a
request to another site. Extensions come before all other MITM rules, which
then apply to what they made of it. `body` is null, and cannot be changed, when
it is no text, is longer than 1 MB (256 KB on phones and routers), or does not
come to its end within 5 seconds; also when an app sends it without saying how
long it is. A request whose body does not arrive in time counts as no answer. They see the request that opens a WebSocket, but not the answer to
it, and its messages only with `part=message`. An extension without one of the two functions lets those
messages pass, unless `in=`, `status=`, `respheader=` or `part=message` asks for just them.

A **WebSocket** stays open, and both sides send messages on it:

```
 app ── {"say":"hi"} ──▶ websocket(m), m.sent = true  ──▶ site
 app ◀── {"ad":1} ─✕──── websocket(m), m.sent = false ◀── site
```

Each message waits for the answer of the script, and those behind it too. `text` is null,
and cannot be changed, when it is no text or is longer than 256 KB, or than 16 KB while
long messages of other connections fill the memory for them. `"block"` drops the
one message, the connection stays open. For both kinds, write two lines.

**Protobuf and gRPC** come as `protobuf`, a text with the numbers of the fields, the same
that you edit in a paused request. `body` or `text` stays null. What the script leaves in
`protobuf` goes on as Protobuf again:

```js
function answer(a) {                // a.protobuf is a text such as  1: "Ann"
  if (a.protobuf) a.protobuf = a.protobuf.replace('1: "Ann"', '1: "Bob"');
}
```

- The messages of a gRPC body stand one below the other, with a line `--- message`
  between them. A body that has not ended after 1 second is a stream: it goes on as it is,
  without `protobuf`. For a stream use a [`field:` rule](#protobuf-and-grpc).
- A binary WebSocket message has `protobuf` if it can be read as that, which is a guess. A
  short one can look like a text as well: then it has both, and you change one of them.
- `protobuf` set to `null` or `""` empties the body. It is not there for anything else, nor for a body that is empty or too long.
- A text that cannot be read as Protobuf counts as a failure of the extension: nothing is
  changed, or with `onfail=block` it is blocked.
- `reply({ protobuf: "1: 5" })` answers with Protobuf.

An extension runs only after you have allowed its code on this device, and
again after each change. A phone or Mac that you set up from the backup of
another one asks again too. One that fails, takes too long or is not allowed
changes nothing; with `onfail=block` the request or answer is blocked. In a
policy the connection then takes the more protected of the two ways it could
have gone: a tunnel rather than none.

To try one on your real traffic first, allow it with **watch only**. It is asked about
everything, but nothing comes of what it answers:

```
                    ┌─ allowed ────▶ the rule does what the extension says
 connection, page ──┤
                    └─ watch only ─▶ goes on as if the rule were not there,
                                     and the log says "would block …"
```

- Requests, answers, messages and connections wait for it as they would for one that counts, so a
  page can come a moment later. A long WebSocket message does not wait while many are being
  looked at: then one that watches misses it, and its log says so. It is also shown answers that are only a part of a page,
  or say that nothing changed (status 304).
- An extension that watches and fails changes nothing either, also with `onfail=block`.
- It keeps its own values (`@storage`, on this device), and its downloads and timers go on. What would
  reach others is only in the log: requests, messages, and values in shared storages or
  in iCloud.
- What the log says is only on this device and only until Snake ends, as all of an
  extension's log.
- The setting goes with the permission: each device has its own.

A router knows the device but not its app: there `c.device` is the device's name
or address, and `c.app` is empty. For the own connections of a computer or phone
it is the other way round, also with the extensions of a router that it follows.
So one that goes by `c.device` can answer differently on the router and on the
device itself.

### What an extension can ask for

An extension that needs more than its answers says so in lines at the top of
its code, before anything else. Each line is a **door**. All doors are closed
until you open them, one by one, on this device; new code asks again. What the
code does not ask for is not there for it.

| Line | What it allows |
|---|---|
| `// @storage` | keeps values of its own on this device |
| `// @shared ads` | reads and writes the storage `ads`, together with every other extension that you allow there |
| `// @storage icloud`, `// @shared ads icloud` | the same in your iCloud, on Mac and iPhone, while “Sync Policies with iCloud” is on. Elsewhere the values stay on the device |
| `// @download list https://example.com/list.txt every 6h` | Snake fetches this one address, every 1 to 24 hours (`6h`) or up to 30 days (`7d`). The script has no say in it, so nothing can be sent this way |
| `// @timer tidy every 10m` | calls the function `timer` every 5 minutes (`5m`) up to 30 days (`30d`), 4 timers at most |
| `// @network example.com` | sends requests to the sites of this rule and gets the answers |
| `// @network !my.example.com` | leaves these sites out, whatever else is open |
| `// @message to sorter` | sends messages to the extension `sorter` |
| `// @message from reader` | gets messages from the extension `reader`. Both have to ask, and both doors have to be open |
| `// @trigger lesson_done(subject: text)` | starts the rules that wait for `lesson_done`, see [below](#names-for-your-rules) |

The sites behind `@network` are written as in a policy, see [Sites](#sites):
`example.com` with everything below it, `=example.com`, `*.example.com`, `~ads`
and so on, one a line. A command cannot stand there.

```js
// @storage
// @download list https://example.com/list.txt every 6h
// @timer tidy every 1d
// @network api.example.com
// @message to sorter
// @message from reader

function downloaded(d) {          // d: name, url, body
  storage.set("list", d.body);
}
let text, list = [];
function connection(c) {
  const now = storage.get("list") ?? "";
  if (now !== text) { text = now; list = now.split("\n"); }
  return c.names.some(n => list.includes(n));
}
function timer(t) {               // t: name, hour, minute, weekday
  storage.set("today", "");
}
function message(m) {             // m: from, text
  network.send({ url: "https://api.example.com/count", method: "POST", body: m.text, note: "count" });
}
function arrived(a) {             // a: url, status, headers, body, note, error
  if (a.error) log(a.note, a.error); else send("sorter", a.body);
}
```

| Function | What it does |
|---|---|
| `storage.get(name)`, `storage.set(name, value)`, `storage.names()` | a value is text; `set` without a value takes it out |
| `shared("ads").get(name)` and so on | the same for a shared storage |
| `send("sorter", text)` | a message, which the other gets in `message` |
| `network.send({url, method, headers, body, note})` | a request; its answer comes to `arrived`, with the same `note` |
| `storage.open`, `shared("ads").open`, `network.open` | whether you opened the door |

Behind a closed door a storage is empty, and `set` and `send` give back `false`
and do nothing. Nothing waits for the network: a script asks and goes on. What a
call of a function sets and sends counts only if that call ends without an error.

**A timer** begins right after you allow the extension, and then keeps its pace while
Snake routes:

```
 allowed ─▶ timer ── 10 min ─▶ timer ── device sleeps ── awake ─▶ timer ── 10 min ─▶ …
```

It never wakes a sleeping phone or computer: a call that was due comes once, within about
five minutes after it is awake. One of an hour or more goes on after a restart of Snake where it was,
a shorter one begins anew.

**Who could send what.** Snake keeps track of what each extension is told: the
sites you visit (`connection`) and the contents of pages (`request`,
`answer` and `websocket`). That goes on to whoever reads a storage that it writes, or gets its
messages, and on from there. The question for the network names all of it. If an
extension could know more than you were told, its network closes until you allow
it again; what it wants to send then comes back to `arrived` with an error. A
storage keeps the mark until you empty it.

**Changed pages are a way out too.** An extension with `request`, `answer` or
`websocket` writes into requests and pages, and the sites you visit see those. So one that
also has a storage, gets messages or reaches the network is asked about in the
same way, and does not run on pages while it could know more than you were told. What it writes there
counts as told to every other extension that reads pages.

An extension that only decides about connections can still let a site notice
whether it was blocked, or which way it was reached. Snake does not count that.

**A storage in iCloud** is exchanged by the app: when it starts, about every five
minutes while it runs, and soon after another device changed something. Of each
value the newest counts; to set a value to what it already is changes nothing. A
device takes part only in storages whose door you opened on it. In iCloud the
values are locked with a key that only your devices have, in iCloud Keychain. What the storage can hold goes along, so a network
door can close because of something that an extension wrote on another device.
"Empty" empties it on all of them. All storages in iCloud together hold 512 KB;
when that is full, the oldest values go.

A storage that no code asks for any more is deleted when Snake starts the next
time. In iCloud it stays for 30 days, and longer while no other extension stores
anything there: empty it before you delete the extension. A fifth
request at once is not kept waiting: `arrived` gets it back with an error.

**The network door is narrow.** Only `https://` at its usual port with a valid
certificate, only the sites named, also when one leads to the next, and never an
address on your own network. A request goes the way your policies give that site,
with their tunnels and kill switches, and is in Activity under the extension's
name. No extension is asked about it. Snake adds nothing that says who you are.

| Limit | Phones, routers | Computers |
|---|---|---|
| one storage | 256 KB | 1 MB |
| one storage in iCloud | 64 KB | 64 KB |
| all storages | 4 MB | 32 MB |
| an answer or a download | 256 KB of text | 1 MB of text |
| requests | 30 a minute, 4 at once, each with an address of 8 KB, 16 KB of headers and 1 KB of `note` at most | the same |
| messages | 60 a minute, 64 KB each | the same |

### Names for your rules

An extension can add functions and triggers of its own to rules in Hiss. Each is a line at
the top of its code, before anything else:

```js
// @function over_limit(minutes: number = 60): boolean
// @trigger lesson_done(subject: text)

function over_limit(c, minutes) {   // c as in function connection, then what the rule gives
  return used(c.names[0]) > minutes;
}
function connection(c) {
  if (c.names.includes("lessons.example")) start("lesson_done", "maths");
  return false;
}
```

Rules take the names with a `use` line, in version 2.1 of Hiss:

```
@rules 2.1
use over_limit, lesson_done from extension "Kids time"

var bonus = false
on lesson_done("maths") -> set($bonus, true, for: 1h)

games.example and over_limit(60) and not $bonus -> drop
```

```
 a connection ─▶ rules ── "over_limit(60)?" ─▶ extension ─▶ true ─▶ drop
                   ▲                                │
                   └──── start("lesson_done") ──────┘
```

- It is asked only if its answer can still change what happens. An answer counts for 2 seconds
  for the same connection and the same values. A connection, or a request, has up to 16 questions, which take
  250 milliseconds at most together.
- Without an answer (the extension is missing, not allowed, slow or broken) the line does not
  count, or with `on_fail: drop` the connection is blocked. If the line could have sent it into a tunnel,
  it goes through the tunnel. One that only watches changes nothing.
- A trigger starts while the extension looks at traffic, so some rule has to ask it for that, as
  `extension("Kids time")` or `run("Kids time")` does.
- Functions also work in the MITM tab, and there the connection that they get
  has no address and always the port 443, also for `http://`.

- **A function** answers with a `boolean`, a `number` or a `text`, never with a place to send
  traffic to. It has 10 milliseconds, as `connection` has, and runs in the same script.
  One that answers with something else than it declares counts as a failure.
- It gets a text, a site and a time (`"22:30"`) as text, a duration in milliseconds, a speed in
  bytes a second, and `null` for `none`. For several values, as in `f("A"|"B")`, it is called once for each.
- **A trigger** is started with `start(name, text)`, only inside `connection`, `request`, `answer` and
  `websocket`, while there is traffic of a device. It counts for that device, and only if the
  call ends without an error. Each has its own switch: while that is off, `start` gives back `false`.
- An extension has up to 16 functions with 8 values each, and 8 triggers. A text that a function answers with
  has up to 1,024 letters, and what a rule gives it about 128 KB in all. One call starts 4 triggers at most, all calls together
  60 a minute, and the text has up to 200 letters in one line. What is more than that is not started, and the log says so.
- A function that fails several times in a row is paused by itself: the others go on.
- One with a function counts as told the sites you visit, and if the function takes a text or a site,
  the contents of pages too: a rule can give it a part of one.

### Test an extension

Tests are a second script, which asks the extension made-up questions and looks at what
it answers. Run them with `snake extension test work-hours.js`
([COMMAND.md](docs/COMMAND.md#test-an-extension)) or by the
[API](docs/API.md#test-an-extension). The apps have no page for them yet.

```
 tests ── x.connection({…}) ──▶ your extension ──▶ true, "block", …
   │                                 │
   └── x.storage, x.requests ◀── stand-ins for storage, network and messages
```

```js
test("takes the site in working hours", (x) => {
  equal(x.connection({ names: ["example.com"], hour: 10 }), true);
  equal(x.connection({ names: ["example.com"], hour: 20 }), false);
});
test("removes the header", (x) => {
  const r = x.request({ url: "https://example.com/", headers: { "x-tracking": "1" } });
  equal(r.headers["x-tracking"], undefined);
});
test("reads the list", (x) => {        // code with @storage and @download
  x.downloaded({ name: "list", body: "a.example" });
  equal(x.storage.get("list"), "a.example");
});
test("counts", (x) => {                // code with @network and @message
  x.message({ from: "reader", text: "hi" });
  equal(x.requests[0].body, "hi");
  x.arrived({ note: "count", body: "ok" });
  equal(x.sent, [{ to: "sorter", text: "ok" }]);
});
```

`x` is the extension, new for each test: nothing is left of the one before.

| In a test | What it does |
|---|---|
| `x.connection({names, address, port, protocol, app, apps, device, network, lookup, hour, minute, weekday})` | gives back `true`, `false`, `"block"` or the word. What you leave out is port 443, `"tcp"`, Monday 12:00, else empty |
| `x.request({url, method, headers, body})`, `x.answer({url, method, status, headers, body})` | gives back the message as it goes on, or `"block"`. One from `reply(...)` has `replied: true`. `body: null` stands for one that the script does not get. `protobuf` in place of `body` stands for [Protobuf](#extensions) |
| `x.websocket({url, sent, text})` | gives back the message as it goes on, or `"block"`. `text: null` stands for one that the script does not get. `protobuf` in place of `text` stands for [Protobuf](#extensions) |
| `x.message({from, text})`, `x.downloaded({name, body})`, `x.timer({name, hour, minute, weekday})`, `x.arrived({note, status, headers, body, error})` | tells the extension something. An answer is for the last request with that `note`, unless it has a `url`. A timer rings Monday 12:00 if you leave that out |
| `x.storage`, `x.shared("ads")` | its storages, with `get`, `set` and `names`. They begin empty |
| `x.requests`, `x.sent`, `x.log` | what it wanted to request and send, and the lines it logged, so far |
| `x.call("over_limit", {names, port, ...}, 30)` | calls a [function for rules](#names-for-your-rules) with a connection, as for `x.connection`, and its values, written as the function gets them. What you leave out, or give as `undefined`, is what it declares |
| `x.started` | the triggers it started so far, each `{trigger, text}` |
| `x.close("network")` | closes a door: `"storage"`, `"shared ads"`, `"message to sorter"`, ... All are open at first |
| `equal(got, want)`, `ok(value)`, `throws(() => ..., "part of the error")` | fails the test if it is not so. A note for the message can stand last in the first two |
| `log(...)` | writes a line under the test |

An error of the extension fails the test, unless `throws` expects it. Its limits, doors
and the checks of its answers are the real ones of this device. Not so in a test:

- requests go nowhere: a test gives the answers itself
- the limits by the minute, and the network that closes when an extension could know more
  than you were told
- something for which the code has no function: here that is an error. In real use a
  request, an answer or a WebSocket message passes as it is, and a message, a download, a timer or an arrival is ignored
- `new Date()` in the code is the real time; `hour`, `minute` and `weekday` are the test's

One test has 2 seconds, all together 10, and there are 200 at most. Promises and `async`
cannot be used in tests. What an extension sends in one test can take as much room as one
storage.

### Options

| Option | Goes with | Values | What it says |
|---|---|---|---|
| `onfail=` | `extension` | `block` | an extension that gives no answer blocks |
| `in=` | all but `fake` and `rewrite` | `upload`, `download` | what the device sends, or what the site answers |
| `part=` | `drop`, `record`, `replace`, `remove`, `fake`, `append`, `extension` | `url`, `headers`, `body`, `message` | where to look. `message` is for WebSockets, not for `fake`; `append` takes only `body` and `message`, `extension` only `message` |
| `regex=` | `drop`, `record`, `replace`, `remove`, `fake` | `true`, `false` | the text is a regular expression. `$1` in `to:` is its first group |
| `app=` | all | an app rule without `app:` | only for this app |
| `method=` | `fake`, all others | `GET`, `POST`, … | only requests of this kind |
| `status=` | all but `fake` and `rewrite` | `404`, `4xx`, `400-499` | only when the site answers this |
| `param=` | all | `"id=1"`, `id` | only requests with this parameter behind the `?` of the address |
| `reqheader=` | all | `"X-Test: 1"`, `X-Test` | only requests with this header |
| `respheader=` | all but `fake` and `rewrite` | `"Content-Type: text/html*"` | only when the site's answer has this header |
| `delay=` | `fake`, `slow` | `500ms`, `2s` | how long to wait, one minute at most |
| `speed=` | `slow` | `50KB`, `2Mbit` | how much a second |
| `status=` | `fake` | `200` to `599` | the status that Snake answers |
| `type=` | `fake` | `text/html` | the kind of the body |
| `header=` | `fake` | `"X-Test: 1"` | a header of the answer |
| `vars=` | `fake` | `true`, `false` | `{path}`, `{host}` and others become the request's own |
| `as=` | `fake` | `text`, `base64` | how the body is written |

`part=` and `regex=` say how to look for a text, so `drop`, `record` and
`fake` need a `;text:` with them. So does `in=` with `drop` and `record`.
`part=url` is only for what the device sends.

`method=`, `status=`, `param=`, `reqheader=` and `respheader=` say for which
requests a rule is. A rule with several of them needs all of them. `method=`
and `status=` can have a list, `GET,POST`, of which one is enough; the other
three can stand there several times, and then all must be true.

- A value is the whole value: `id=1` is not `id=10`. `*` in it is any text.
- With only the name, `id` or `X-Test`, any value will do. `id=` and `X-Test:`
  are for an empty one.
- Capital letters count, but not in the name of a header.
- Parameters are written as they read: `"q=a b"` is for `?q=a%20b` and `?q=a+b`.
  Write `*` for an `&`, a line break, or a space at the start or end of a value.
- `param=`, `reqheader=`, `respheader=` and `status=` go by what the app and the
  site sent, whatever other rules changed. `method=` goes by the method that an
  extension gave the request.
- `status=` and `respheader=` make a rule about the answer: `drop` then still
  sends the request, but the app gets no answer. That is why `fake`, which
  answers before the site is asked, and `rewrite` have neither of them.

<!-- check: mitm -->

| Example | It means |
|---|---|
| `drop[param="id=1"]:example.com/api` | block requests such as `/api?id=1&lang=en` |
| `replace[param="lang=en";reqheader="X-Test: 1"]:example.com;text:old;to:new` | only with this parameter and this header |
| `remove[respheader="Content-Type: application/json*"]:example.com;field:ads` | only in answers that say they are JSON |
| `fake[reqheader=Authorization;status=401]:example.com/me` | answer 401 to those that sign in |

Without `in=` and `part=`:

| Command | Direction | Place |
|---|---|---|
| `drop`, `record` with a text | both | everywhere |
| `replace`, `remove` | download | the body |
| `append` | download | the body |
| `header` | upload | the headers |
| `slow` | both | the body; it waits before the request |

<!-- check: mitm -->

| Example | It means |
|---|---|
| `drop[in=upload;part=headers]:example.com;text:secret` | only headers that the device sends |
| `record[regex=true]:example.com;text:id=\d+` | the text is a regular expression |
| `drop[app=curl]:example.com;text:secret` | only for the program curl |

### Parts

| Part | Goes with | Its value |
|---|---|---|
| `text:` | `drop`, `record`, `replace`, `remove`, `fake` | the text to look for |
| `to:` | `replace`, `rewrite` | what to put in its place, or the new path, also [on another site](#rewrite-to-another-site) |
| `field:` | `replace`, `remove`, `append` | a place in JSON: `user.name`, `items[0].price`, `items.*.price`. A document over 1 MB is not changed. In Protobuf and gRPC a place goes by [field numbers](#protobuf-and-grpc) |
| `value:` | `append` with `field:` | what to add there |
| `body:` | `fake`, `append` | the whole answer, or the text to add |
| `run:` | `extension` | the name of an extension |
| `set:`, `add:` | `header` | the header with its value |
| `delete:` | `header` | only the header's name |

### Values and quotation marks

These are the values of MITM rules. A value with a space, `:`, `;` or `"`,
or with `'` at its start, needs `""` or `''` around it, in options and in
parts. A backslash in front of each such character works too.

<!-- check: mitm -->

| Write | The value is |
|---|---|
| `drop:example.com;text:secret` | secret |
| `drop:example.com;text:"token: abc"` | token: abc |
| `drop:example.com;text:token\:\ abc` | token: abc |
| `drop:example.com;text:"say \"hi\""` | say "hi" |
| `drop:example.com;text:'say "hi"'` | say "hi" |
| `drop[app="name:curl"]:example.com` | name:curl |

These are refused, because they could be read in two ways:

<!-- check: mitm refused -->

| Write | What is wrong |
|---|---|
| `drop:example.com;text:token: abc` | the colon and the space need quotation marks |
| `drop:example.com;text:"token` | the last quotation mark is missing |
| `drop:example.com;text:"a" b` | something stands behind the value |

A backslash takes away the meaning of the character behind it. `\n`, `\r` and
`\t` are a new line, a return and a tab. In a regular expression backslashes
belong to the expression.

## Where each rule works

| | Mac, Windows | Android | iPhone | Linux | Router |
|---|---|---|---|---|---|
| Sites, `drop:`, `route:`, `if:` | yes | yes | yes | yes | yes |
| `session:` | as a plain site | as a plain site | as a plain site | as a plain site | yes |
| `redirect:`, `drop:` with an expression, `blockDNS=`, `matchReverseDNS=` | yes | yes | yes | yes | yes |
| Addresses and networks | yes | yes | yes | yes | yes |
| `!ip:`, `!cidr:` | yes | yes | yes | yes | no |
| `share=` with a device | Snake Server | no | no | Snake Server | yes |
| `share=` with a group | no | no | no | no | yes |
| `app:` with `id:` | no | yes | no | no | no |
| `app:` with a path, `folder:`, `exact:`, `where:` | yes | yes | no | no | no |
| `app:` with `name:`, `pid:`, `children:` | yes | no | no | no | no |
| `app:` with `device:` | Snake Server | no | no | Snake Server | no |
| MITM rules | yes | yes | yes | yes | yes |
| MITM rules on `http://` pages | yes | yes | yes | yes | not released yet |
| `extension:` | yes | yes | yes | yes | in MITM rules; in policies with the experiment "Let the apps' engine choose the tunnel"; not in rule lists |
| `app=` in MITM rules | yes | yes | no | no | no |

The router column is Snake 2.2.0; "not released yet" is in its experimental
builds only. "Snake Server" means that it is for
the devices connected to this one. An older Snake does not load settings
that have a rule it does not know.

## Easy to mix up

| Word | Here | There |
|---|---|---|
| `drop:` | policy: no connection to the site at all | MITM: single requests, or what contains a text. An app that does not accept Snake's certificate still gets through. |
| `*` | in a name: any text up to the next dot; in a path: up to the next `/`, or any text at its end | alone: every site that other MITM rules open (behind a command), or every site in this policy's rules (without one, MITM only) |
| `**` | in a name or a path: any text | alone: every site |
| `(` `)` | with `\|`: a group, any of the names | with commas: an expression, all of them hold |
| `to:` | `redirect`: the site or address to connect to | `replace`: the text to put there, `rewrite`: the new path, or another site with it |
| `part=` and part | the option `part=`: where in the traffic to look | a part of the rule, such as `;text:` |
| `route` | the command `route:` | the option `app[route=false]`: this line only gives the tag |
| `app` | `app[…]:` in front of a policy rule | `[app=…]` as an option of a MITM rule |
| `type=` | `drop`: how it blocks | `fake`: the kind of the body |
| `status=` | most commands: what the site answered | `fake`: what Snake answers |
| header | `header=`: what `fake` answers with, `reqheader=` and `respheader=`: a condition, the command `header:` | `part=headers`, a place to look |
| Taking away | `remove:` a text or field, `delete:` a header | `drop:` blocks, and changes nothing |
| Separators | policy options: `;` or `,` | MITM options: `;` only |
| Regular expressions | a site: `/…/`, capital letters make no difference | a MITM text: `regex=true`, capital letters count |
| Quotation marks | MITM values need them for spaces and colons | policy rules have none |

## Two versions

Version 2 of the rules is a language of its own, Hiss. How it is written, side by
side with version 1, is in
[LANGUAGE.md of snake-hiss](https://github.com/irisariuan/snake-hiss/blob/main/LANGUAGE.md).
Rules are in version 2 if their first line is `@rules 2`. All others are in version
1, which stays as it is.

- The newest form of version 2 begins with `@rules 2.1`. The apps offer that one, and rules
  in version 2 stay as they are until you change them.
- **Update Snake everywhere first.** An app that does not know version 2 colours and
  checks all rules as version 1. An older Snake does not load settings with rules of a
  version that it does not know, and one that knows `@rules 2` may not know `@rules 2.1`.
- A newer Snake can find a mistake in a rule that an older one took. The settings
  are still used and can be changed. Until you correct the rule, its policy blocks all
  that it is for, or its MITM tab opens no site, and Snake says so.
- Each policy and each rule list has its own version. A policy in version 2 can use
  lists in version 1: they are converted each time, and stay as they are. If a rule
  of the list has no form in version 2, the policy is not saved, and the message
  names the rule. A policy in version 1 cannot use a list in version 2.
- In version 2, addresses and network numbers stand among the rules (`10.0.0.0/8`,
  `AS13335`). The apps that a policy is for can still be chosen beside its rules.
  Then the rules, those for single apps too, count for these apps only.
- A policy's MITM tab has the same version as its rules, and its own first line
  `@rules 2`. If one of the two is empty, the other can be in either version.
- From version 2.1 on a policy has one text. Its MITM rules stand there in
  `@place mitm { }`, and its MITM tab is empty. The names above count in both. Only for a
  policy from a followed router your own MITM rules stay in a tab. A policy that has only
  MITM rules takes no traffic, and they count for what no policy takes.
- A rule list in version 2.1 can have such a block too, or only MITM rules, below the line
  `@place mitm`. They count for each policy that uses the list as if they stood in its own
  text, also for one in version 2 that has a MITM tab.
- In version 2.1 `then` can stand behind `run(...)`: what follows is done once the
  extension has answered and did not block, also if it changed nothing. It is left out if
  the extension fails, takes too long, is switched off or has no such function. One that
  only watches has succeeded when it answered, whatever it would have done.
- Lists of MITM rules alone stay in version 1. A policy in version 2 cannot use them.
- The MITM tab of a policy from a followed router stays in version 1 as long as the
  router's rules are.
- A MITM tab in version 2 counts as a whole. If rules come from another device and
  wait for your yes, the tab that you agreed to before goes on, all of it, as long as
  the policy still takes the same traffic. If its other rules, apps or lists changed
  too, or a `redirect` came that you have not agreed to, nothing is opened for the
  policy until you say yes. Then the tab blocks nothing either.
- MITM rules in version 2.1 that come from another device wait for your yes if they say
  something else than before. What counts is what they mean, with all that names stand
  for: a comment does not ask you again. If one is for `*`, `**` or a pattern, or uses a
  `var`, a change of what the policy takes does. The policy's other rules count at once.
  Until you say yes, the whole text from before decides what is opened, and `*` has the
  sites that it had then. But nothing is opened if a rule in it is for `**` or a pattern
  and the policy takes other traffic now, or if a new `redirect` came.
- In the MITM tab, `port` is not known, and `protocol` is always `tcp`, as QUIC is
  not intercepted. Content rules that are kept apart from the tab
  (`Policy.content`) are done before those of the tab.
- A list in version 2 that is read from a file or an address counts as a whole: with
  a mistake in it, a `redirect` or an `extension(...)`, it is not used, and nothing
  is left out.
- The apps can convert rules from version 1 (`POST /v1/rules/convert`). A rule that
  has no form in version 2 then is only a comment, and the answer names it.
- Single rules in version 2 cannot be kept on one device; a whole policy can.
- `network("Home")` is the network of the saved router with the name Home, and
  `on join` and `on leave` tell when the device comes there or goes. `on join` also
  counts when Snake starts there, but not for a rule that you save while you are
  there. Other networks are not known yet: a rule that blocks on one of them blocks
  everywhere, and what one routes may go through the policy everywhere.
- Rules can start by the clock: `on time(22:00) -> turn_on("Work")`. It does what the
  switch of the policy does, in the profile that is in use. Only a policy's own rules
  can turn policies on and off: not a rule list, and not the rules of a policy from a
  router. If no policy has the name, or several do, nothing happens, and Snake says
  so.
- From version 2.1 on a `redirect` can name the port to connect to and places to try
  one after the other: `nas.example -> redirect(192.0.2.10 else 192.0.2.11, port: 8443)`.
  The next place is tried if the one before has no address, or if none of its addresses
  (up to four) takes a connection, which has about 4 seconds for each tunnel that can go
  there. Then Snake leaves that place out for a minute, or until the network or the
  settings change. It does not go on to the next place if a `drop` refuses the place, or
  if the tunnel to it is down. A tunnel that is up but cannot carry the address (an IPv6
  address, for one) does count as not reached. For UDP only the first place counts: nothing
  says that a packet did not arrive. Rules for a port go by the one that the app asked
  for; only a `drop` is asked again with the new address and port.
- From version 2.1 on `on join("Home")` and `on leave("Home")` turn policies on and off
  too. While Snake looks for the network, a policy that such a rule can turn on counts as
  on, and what it is for waits for its tunnel. A policy that goes out directly does not
  count as on before the network is known. Snake remembers the last network, so the
  switches also change when it starts somewhere else. What `set` does then stays as it
  was: only `on join` starts. A start on the same network leaves the switches as they
  are.
- From version 2.2 on a `drop` also ends the connections that are open when it begins to fit:
  by the time, a variable, the network or a change of the rules. `drop(cut: false)` only
  blocks new ones. While Snake looks for the network, or an extension has not
  answered, nothing ends.
- The action `cut`, also new in 2.2, ends open connections once: `login.example -> cut(media.example)`.
  It is for every app that the policy is for. What a connection over UDP still sends is
  refused for a minute, as nothing else tells the app that it ended.
- From version 2.2 on the apps of a policy stand in its text too, in a block of their own:

  ```
  @rules 2.2
  @place app {
    app("Slack")
    !app("Safari")
  }
  ```

  Each block works or does not work by itself. Where the system never says which app connects
  (iPhone, Linux), only the app block is off; the other rules and the MITM block go on.
- With All Traffic, the lines of its text that have only an app or a device say whose traffic
  that is. Without such a line it is that of all.
- From version 2.2 on a rule list is named in the text, `use list "Work"`, also inside of an
  `if`: then it counts for these apps only.
- An older policy can be changed to 2.2 as a whole, with its apps and lists. Where that could
  not mean the same, it stays as it is and Snake says which line is in the way. One thing
  differs: while it is not known which app connects, what blocks for an app blocks.
- After sleep Snake waits up to a minute until it knows the network, then does what
  was due meanwhile, for the last 24 hours at most. What was due while Snake did not
  run is not done later: the computer was off, routing was stopped, or on a phone the
  VPN was off.
- A policy from a router is meant only if none of your own has the name.
- If your devices sync the switches of policies too, a rule that turns one off on one
  device does so on all. The clock of each device counts, in its own time zone.
- Rules that ask for the time, and extensions that are told it, go by the time zone
  of the device. A new one counts within a minute on macOS and Linux, and after a
  restart of Snake on Windows. On phones it is UTC until the app tells the zone
  (`SetZone`), which needs its next version. `new Date()` in an extension stays UTC
  there: use the `hour`, `minute` and `weekday` that it is given.
- On Linux and the iPhone, which app connects is never known: `app("curl")` fits
  nothing there. Elsewhere, if it is not known for a connection, a rule for an app
  that blocks does block. For a lookup it counts as another app.
