// What Snake puts around the code of an extension. It runs before that code
// and keeps the built-in functions it needs, so that the code can redefine
// them only for itself. The names of functions that the code can call begin
// with snake_: where an error came from skips them (see place in script.go).
((call) => {
  "use strict";
  const { parse, stringify } = JSON;
  const text = String;
  const list = Array.isArray;
  const evaluate = eval;
  const define = Object.defineProperty;
  const keys = Object.keys;
  const apply = Reflect.apply, finite = Number.isFinite;
  const bound = Function.prototype.call;
  const cut = bound.bind(String.prototype.substring);
  const lower = bound.bind(String.prototype.toLowerCase);

  // Nothing here waits, and what remains of these only costs memory.
  delete globalThis.Atomics;
  delete globalThis.SharedArrayBuffer;

  const LINES = 100, WIDTH = 500, NOTES = 65536;

  // One text, each line with "\0" behind it. No array: that would give Go
  // whatever Array.prototype.toJSON of the script says.
  let lines = "", count = 0;
  function snake_log(...values) {
    if (count > LINES) return;
    if (count++ === LINES) {
      lines += "...\0";
      return;
    }
    let line = "";
    for (let i = 0; i < values.length && line.length <= WIDTH; i++) {
      const v = values[i];
      const s = typeof v === "object" && v !== null && !(v instanceof Error) ? stringify(v) : text(v);
      line += (i ? " " : "") + s;
    }
    lines += (line.length > WIDTH ? cut(line, 0, WIDTH) + "..." : line) + "\0";
  }

  const kept = { __proto__: null };
  let used = 0;
  function snake_get(name) {
    return kept[text(name)];
  }
  function snake_set(name, value) {
    name = text(name);
    const old = kept[name] === undefined ? 0 : name.length + kept[name].length;
    if (value === undefined || value === null) {
      delete kept[name];
      used -= old;
      return;
    }
    value = text(value);
    const now = used - old + name.length + value.length;
    if (now > NOTES) throw new RangeError("the notes of an extension have at most 64 KB");
    kept[name] = value;
    used = now;
  }

  const replies = new WeakSet();
  const add = replies.add.bind(replies), has = replies.has.bind(replies);
  function snake_reply(r) {
    r = { status: 200, headers: {}, body: "", ...r };
    add(r);
    return r;
  }

  const give = (name, value) => define(globalThis, name, { value, writable: true, configurable: true });
  give("log", snake_log);
  give("notes", Object.freeze({ get: snake_get, set: snake_set }));
  give("reply", snake_reply);

  // What the code asks for at its top, and only that, has a name here. Whether
  // the door is open is looked at behind call, in Go.
  const storage = (key) => Object.freeze({
    get open() { return call("open", key); },
    get: function snake_get(name) {
      const v = call("get", key, text(name));
      return v === null ? undefined : v;
    },
    set: function snake_set(name, value) {
      return call("set", key, text(name), value === undefined || value === null ? null : text(value));
    },
    names: function snake_names() {
      return parse(call("names", key));
    },
  });
  function doors(own, names, sends, net, starts) {
    if (own) give("storage", storage(""));
    if (names.length > 0) {
      const all = { __proto__: null };
      for (let i = 0; i < names.length; i++) all[names[i]] = storage(names[i]);
      give("shared", function snake_shared(name) {
        const s = all[lower(text(name))];
        if (s === undefined) throw new TypeError("the code does not ask for this at its top: // @shared " + text(name));
        return s;
      });
    }
    if (starts.length > 0) {
      give("start", function snake_start(name, value) {
        name = text(name);
        let is = false;
        for (let i = 0; i < starts.length; i++) is = is || starts[i] === name;
        if (!is) throw new TypeError("the code does not ask for this at its top: // @trigger " + name);
        return call("start", name, value === undefined || value === null ? "" : text(value));
      });
    }
    if (net) {
      give("network", Object.freeze({
        get open() { return call("network"); },
        send: function snake_send(r) {
          if (typeof r === "string") r = { url: r };
          if (typeof r !== "object" || r === null) throw new TypeError("write it as in network.send({ url: \"https://example.com/\" })");
          const { url, method, headers: given, body, note } = r;
          const h = given === undefined ? {} : headers(given);
          if (h === null) throw new TypeError("headers must be an object");
          return call("fetch", stringify({
            url: text(url), method: method === undefined ? "" : text(method), headers: h, note: note === undefined ? "" : text(note),
          }), body === undefined || body === null ? null : text(body));
        },
      }));
    }
    if (sends) {
      give("send", function snake_send(to, value) {
        return call("send", text(to), text(value));
      });
    }
  }

  const find = (name) => evaluate("typeof " + name + " === 'function' ? " + name + " : undefined");

  // wrong is an answer that means nothing, said to the user.
  const wrong = (why) => stringify({ wrong: why });

  function headers(given) {
    const out = { __proto__: null };
    if (typeof given !== "object" || given === null || list(given)) return null;
    const names = keys(given);
    for (let i = 0; i < names.length; i++) {
      const v = given[names[i]];
      if (v === undefined || v === null) continue;
      const values = [];
      if (list(v)) {
        for (let j = 0; j < v.length; j++) values[j] = text(v[j]);
      } else {
        values[0] = text(v);
      }
      out[names[i]] = values;
    }
    return out;
  }

  const refused = (v) =>
    typeof v === "object" && v !== null && typeof v.then === "function" ? wrong("async functions cannot be used") : "{}";

  // Of a header that is there once a script gets the value itself.
  function single(several) {
    const out = {};
    for (const name in several) out[name] = several[name].length === 1 ? several[name][0] : several[name];
    return out;
  }

  // The texts are those of the helper: they are translated.
  const FIXED = "this body cannot be changed: it is too long or not text";
  const NUMBERS = "protobuf must be text with the numbers of the fields, as in 1: \"Ann\"";
  const NONE = "there is no Protobuf to change here";

  let body = null;
  const functions = { __proto__: null };
  const work = {
    __proto__: null,

    // The functions the code has. After its first run they stay what they are.
    look(names) {
      names = parse(names);
      const found = [];
      for (let i = 0; i < names.length; i++) {
        const f = find(names[i]);
        if (f === undefined) continue;
        functions[names[i]] = f;
        found[found.length] = names[i];
      }
      return stringify({ functions: found });
    },

    connection(head) {
      const f = functions.connection;
      const v = f(parse(head));
      if (v === true) return '{"yes":true}';
      if (v === false || v === undefined || v === null || v === "") return "{}";
      if (v === "block") return '{"block":true}';
      if (typeof v === "string") return stringify({ word: v });
      if (typeof v === "object" && typeof v.then === "function") return wrong("async functions cannot be used");
      return wrong("connection must return true, false, \"block\" or a word");
    },

    // A function that the code declares for rules.
    declared(head) {
      const q = parse(head);
      const f = functions[q.name];
      if (f === undefined) return wrong("the code has no function " + q.name);
      // Not with ...: the code can change how lists are gone through.
      const given = [q.of];
      for (let i = 0; i < q.args.length; i++) given[i + 1] = q.args[i];
      const v = apply(f, undefined, given);
      if (typeof v === "object" && v !== null && typeof v.then === "function") return wrong("async functions cannot be used");
      if (typeof v !== q.result || (q.result === "number" && !finite(v))) {
        return wrong(q.name + " must return a " + (q.result === "string" ? "text" : q.result) + ", as it declares");
      }
      return stringify({ value: v });
    },

    message(head, given, name) {
      const m = parse(head);
      m.headers = single(m.headers);
      // What stands for Protobuf is not in body: a script that does not know of
      // it is to find no text there.
      const proto = m.protobuf === true;
      m.body = proto ? null : given;
      if (proto) m.protobuf = given;
      let v = functions[name](m);
      if (v === undefined) v = m;
      if (v === "block") return '{"block":true}';
      if (typeof v !== "object" || v === null) return wrong(name + " must return the message, \"block\" or nothing");
      if (typeof v.then === "function") return wrong("async functions cannot be used");
      const reply = has(v);
      if (reply && name !== "request") return wrong("reply can only be used for a request");
      const out = headers(v.headers);
      if (out === null) return wrong("headers must be an object");
      let after = v.body, packed = false;
      // Left out of a new object it stays; only null or "" empties it.
      let fields = v.protobuf === undefined ? (proto && !reply ? given : null) : v.protobuf;
      // { ...r, body: "…" }: r is the request.
      if (reply && proto && fields === given && after !== undefined && after !== null) fields = null;
      if (fields !== null && typeof fields !== "string") return wrong(NUMBERS);
      if (reply && fields !== null) {
        after = fields;
        packed = true;
      } else if (!reply && proto) {
        if (after !== undefined && after !== null) return wrong(FIXED);
        after = fields;
        packed = true;
      } else if (fields !== null) {
        return wrong(NONE);
      }
      if (after === undefined) after = reply ? "" : null;
      if (after !== null && typeof after !== "string") return wrong("body must be text; JSON.stringify makes text of an object");
      if (!reply && after === null && given !== null) after = "";
      const same = !reply && after === given;
      body = same ? null : after;
      return stringify({
        reply, same,
        message: { url: text(v.url), method: text(v.method), status: +v.status || 0, headers: out, protobuf: packed },
      });
    },

    websocket(head, given) {
      const m = parse(head);
      // The body is Protobuf, or text; also is the same message as Protobuf.
      const was = m.protobuf === true ? given : m.also === undefined ? null : m.also;
      const texts = m.protobuf === true ? null : given;
      delete m.also;
      m.text = texts;
      if (was !== null) m.protobuf = was;
      let v = functions.websocket(m);
      if (v === undefined) v = m;
      if (v === "block") return '{"block":true}';
      if (typeof v !== "object" || v === null) return wrong("websocket must return the message, \"block\" or nothing");
      if (typeof v.then === "function") return wrong("async functions cannot be used");
      let after = v.text, fields = v.protobuf;
      if (fields === undefined) fields = was; // as in message
      if (fields !== null && typeof fields !== "string") return wrong(NUMBERS);
      if (was === null && fields !== null) return wrong(NONE);
      if (was !== null && fields === null) fields = "";
      if (fields !== was) {
        body = fields;
        return stringify({ same: false, protobuf: true });
      }
      if (after === undefined) after = null;
      if (texts === null && was !== null && after !== null) return wrong(FIXED);
      if (after !== null && typeof after !== "string") return wrong("text must be text; JSON.stringify makes text of an object");
      if (after === null && texts !== null) after = "";
      const same = after === texts;
      body = same ? null : after;
      return stringify({ same });
    },

    // What nobody waits for: the answer does not count.
    event(head, given, name) {
      const m = parse(head);
      if (m.headers !== undefined) m.headers = single(m.headers);
      if (name !== "timer") m[name === "message" ? "text" : "body"] = given;
      return refused(functions[name](m));
    },

    doors(names) {
      const d = parse(names);
      doors(d.own, d.shared, d.sends, d.net, d.starts);
      return "{}";
    },

    // Without a copy for Go of what is too long.
    body(most) {
      const b = body;
      body = null;
      return b.length > most ? null : b;
    },

    log() {
      const l = lines;
      lines = "";
      count = 0;
      return l;
    },
  };
  const HEAD = 262144;
  return (what, a, b, c) => {
    const out = work[what](a, b, c);
    if (what !== "body" && what !== "log" && out.length > HEAD) return wrong("the answer is too long");
    return out;
  };
})
