# Hiss, version 2 of the rule language (proposal)

The language of today stays as version 1. Every example here is read by
`doc_test.go`, so it is a rule that works.

## One shape: trigger -> action

```
 on connect(example.com) and port == 443  ->  drop(reply: pretend)
 ───────────┬─────────── ───────┬───────      ─┬── ───────┬──────
         trigger            condition        action    argument
```

Most rules start when an app connects, so that goes without saying: a site alone
is short for `on connect(...)`, or for `on request(...)` in the MITM tab.

<!-- check: connections -->

```
example.com and port == 443 -> drop        # the same rule, short
```

Without `->` a line does what its place is for: a policy routes the site, the
MITM tab opens it. `!` in front of a line leaves the site out, for every trigger.

### Triggers

| Trigger | It starts when | What can be done |
|---|---|---|
| `on connect(SITE)` | an app connects; meant when a policy rule names none | everything |
| `on lookup(SITE)` | an app looks the name up | `set`; `route` and `drop` with `for:` |
| `on join("NAME")`, `on leave("NAME")` | the device changes its network; without a name: any network | `set` |
| `on request(SITE)` | a request is sent; meant when a MITM rule names none | everything in the MITM tab |

An answer has no trigger of its own: a rule that asks for `status` or
`response_body` waits for it. A trigger by the clock is not decided yet.

<!-- check: connections -->

```
var home = false

on join("Home")  -> set($home, true)
on leave("Home") -> set($home, false)

on lookup(cdn.example) -> route(for: 10m)
on connect(nas.example) and not $home -> drop
```

### Several triggers, several actions

A comma stands between triggers and between actions. Any of the triggers starts
the line, and each of the actions is done.

<!-- check: connections -->

```
var seen = false

ads.example, track.example and port == 443, on lookup(cdn.example)
  -> drop(for: 10m), set($seen, true)
```

- A condition belongs to its own trigger: port 443 counts for `track.example` only.
- Triggers of different kinds may share a line. Each action must make sense for
  every one of them, or the line is refused.
- The actions are done from left to right. Two that cannot both be done, such as
  `drop` and `route`, are refused when saving.
- When two triggers of a line fit the same connection, the line is done once.
- When another line decides the connection instead, the line's `set` is still done.
- `!` takes one site or group: `!(a.example|b.example)`.

## Version 1 and 2 side by side

### Policy rules

<!-- pairs: connections -->

| Version 1 | Version 2 |
|---|---|
| `example.com` | `example.com` |
| `!bank.example` | `!bank.example` |
| `drop:ads.example` | `ads.example -> drop` |
| `drop[type=pretend]:ads.example` | `ads.example -> drop(reply: pretend)` |
| `drop[blockDNS=true]:ads.example` | `ads.example -> drop(dns: true)` |
| `drop:or:(ads.example, track.example)` | `(ads.example\|track.example) -> drop` |
| `drop:and:(~ads, not:ok.example)` | `~ads and not ok.example -> drop` |
| `redirect:old.example;to:new.example` | `old.example -> redirect(new.example)` |
| `route[ttl=10m]:cdn.example` | `cdn.example -> route(for: 10m)` |
| `route[matchReverseDNS=true]:**.example.com` | `**.example.com -> route(reverse_dns: true)` |
| `route[ttl=10m;onlookup=true]:cdn.example` | `on lookup(cdn.example) -> route(for: 10m)` |
| `cidr:203.0.113.0/24` | `203.0.113.0/24` |
| `drop:asn:13335` | `AS13335 -> drop` |
| `app:name:curl` | `app("curl")` |
| `app:(name:curl):example.com` | `app("curl") and example.com` |
| `extension:pick;is:work` | `extension("pick") == "work" -> route` |
| `if:video.example;then:route:**.cdn.example;else:drop:**.cdn.example` | `if connected(video.example) { **.cdn.example } else { **.cdn.example -> drop }` |

### MITM rules

<!-- pairs: interception -->

| Version 1 | Version 2 |
|---|---|
| `example.com` | `example.com` |
| `drop:example.com/ads` | `example.com/ads -> drop` |
| `drop:example.com;text:secret` | `example.com and anywhere contains "secret" -> drop` |
| `drop[in=upload;part=headers]:example.com;text:secret` | `example.com and request_headers contains "secret" -> drop` |
| `record[regex=true]:example.com;text:id=\d+` | `example.com and anywhere matches /id=\d+/ -> record` |
| `replace:example.com;text:old;to:new` | `example.com -> replace("old", "new")` |
| `replace:*;text:old;to:new` | `* -> replace("old", "new")` |
| `remove:example.com;text:old` | `example.com -> remove("old")` |
| `append:example.com;body:"<p>hi</p>"` | `example.com -> append("<p>hi</p>")` |
| `header:example.com;set:"User-Agent: Test"` | `example.com -> set_header("User-Agent", "Test")` |
| `replace:example.com;field:user.name;to:Bob` | `example.com -> set_field("user.name", "Bob")` |
| `fake[status=404]:example.com/api;body:"not here"` | `example.com/api -> fake("not here", status: 404)` |
| `rewrite:example.com/v1;to:/v2` | `example.com/v1 -> rewrite("/v2")` |
| `slow[delay=2s;speed=50KB]:example.com/video` | `example.com/video -> slow(delay: 2s, speed: 50KB)` |
| `drop[method=POST;param="id=1"]:example.com` | `example.com and method == POST and param("id") == "1" -> drop` |
| `drop[status=4xx]:example.com` | `example.com and status in 400..499 -> drop` |
| `extension:example.com;run:clean` | `example.com -> run("clean")` |

## Sites

All forms of version 1 stay as they are, and names can have a group in them.

<!-- check: connections -->

```
example.com                  # the name and everything below it
=example.com                 # only this name
.example.com                 # only what is below it
*.example.com                # * is any text up to the next dot
**.example.com               # ** is any text
~ads                         # every name with "ads" in it
/^cdn\d+\./                  # a regular expression
(a.example|b.example)        # one of them
(www|api).example.com        # new
example.(com|org)            # new
```

### The two stars

Alone, `*` and `**` are constants of the language. They go wherever a site goes
and cannot be defined anew. Inside a name or a path a star is a wildcard.

| Constant | It stands for |
|---|---|
| `**` | every website |
| `*` | every site that this policy names, in its rules or in its MITM tab |

`*` has this one value everywhere. What `!` leaves out stays left out, and `**`
in another rule names nothing. It differs from version 1 behind a command: there
`*` is only what other MITM lines open.

<!-- check: interception -->

```
*                                   # open every site that this policy names
* and method == POST -> record
**/ads -> drop                      # on every website
```

## Constants, functions and variables

<!-- check: connections -->

```
const browsers = app("/Applications/Safari.app") or app("Google Chrome*")
const break    = 10m

fn ads_of(name: site, word: text = "ads") = **.$name and ~$word
fn quiet(time: duration) = -> drop(reply: pretend, for: $time)

ads_of(news.example) -> quiet($break)
ads_of(shop.example, word: "promo") -> drop
$browsers and games.example -> drop
```

A `const` never changes. A `fn` has a type for each of its values and only works
out an answer: a target, or the name of what to do. It does nothing by itself. A `var`
changes while Snake runs, for each device, and stays of the type it began with:

<!-- check: connections -->

```
var guests = false

on lookup(switch.example) -> set($guests, not $guests)    # each lookup switches it
door.example -> set($guests, true, for: 2h)

if $guests {
  bank.example -> drop
  nas.example  -> drop
} else {
  nas.example
}
```

## Texts

| Text | What it is |
|---|---|
| `'...'` | taken exactly as it stands: for Windows paths and other plain text |
| `"..."` | puts in what `$name` or `${name}` stands for, and knows the signs below |

| In `"..."` | It gives |
|---|---|
| `\"` `\'` | a quotation mark |
| `\\` | a backslash |
| `\$` | a dollar sign; one that no letter follows, as in `"$5"`, needs no `\` |
| `\n` `\t` `\r` | a new line, a tab, a return |

Anything else behind `\`, and a `$name` that does not exist, is refused. A text
with `'` in it goes in `"..."`. Sites, paths and conditions need no escapes.

<!-- check: interception -->

```
const who = "Ann"
var visits = 0

shop.example -> replace('C:\old\$name', "Hello $who")
shop.example/hello -> fake("$path was asked for, $visits times before")
```

In what an action writes, `$url`, `$host`, `$path`, `$query` and `$method` are the
parts of the request (`vars=true` in version 1), and a `var` is what it is at that moment.

In a path `*` is a wildcard. For the sign itself ask for the address as a text:

<!-- check: interception -->

```
shop.example and request_url contains '/a*b' -> record
```

## Conditions

<!-- check: connections -->

```
games.example and time in 22:00..07:00 -> drop
work.example and weekday in [sat, sun] -> drop
(mail.example or chat.example) and not network("Home") -> route
example.com and port == 8443 and protocol == tcp -> drop

if connected(video.example) {
  **.cdn.example -> route(for: 10m)
}
```

<!-- check: interception -->

```
shop.example/api/*/orders and method in [POST, PUT] -> record
shop.example and response_header("Content-Type") matches "text/html*"
  -> replace("Buy", "Look"), append("<p>changed</p>")
(a.example|b.example)/old -> fake("gone", status: 410)
```

## Which rule wins

As today, whatever the order of the lines: `!`, then `drop`, then `redirect`,
then `route`. Of several with the same action the first counts. In the MITM tab
`drop` comes before `fake`, `fake` before `rewrite`; those that change contents
are all done, from top to bottom.

## Versions

- Each policy has a version, for its rules and its MITM tab together. Each rule
  list has its own, so a policy in version 2 can use a list in version 1.
- What is saved today stays in version 1 and is never rewritten by itself.
- Both versions are read into the same rules, which one engine decides.
- A text file says it in its first line: `@rules 2`. Without it, it is version 1.
