// What Snake puts around the tests of an extension (testing.go). The extension
// itself is in an engine of its own, behind call, just as Snake runs it. As in
// prelude.js, the functions that a test can call have names with snake_ in front.
((call) => {
  "use strict";
  const { parse, stringify } = JSON;
  const text = String;
  const list = Array.isArray;
  const keys = Object.keys;
  const has = Object.hasOwn;
  const same = Object.is;
  const define = Object.defineProperty;
  const protoOf = Object.getPrototypeOf, plain = Object.prototype;

  function snake_ask(what, ...values) {
    let r;
    try {
      r = call(what, ...values);
    } catch (e) {
      throw new Error(e.message); // with the line of the test
    }
    return r === null || r === undefined ? undefined : parse(r);
  }

  function snake_show(v) {
    if (v === undefined || typeof v === "function" || typeof v === "symbol" || typeof v === "bigint") return text(v);
    if (typeof v === "number") return text(v); // NaN
    const s = stringify(v);
    return s.length > 200 ? s.substring(0, 200) + "..." : s;
  }

  // What a Map or a Date holds is not in its names.
  function snake_plain(v) {
    const p = protoOf(v);
    if (!list(v) && p !== null && p !== plain) throw new TypeError("only values, lists and plain objects can be compared");
  }

  // The same values, whatever the order of the names. One that is undefined is
  // as good as none.
  function snake_alike(a, b) {
    if (same(a, b) || a === b) return true;
    if (typeof a === "object" && a !== null) snake_plain(a);
    if (typeof b === "object" && b !== null) snake_plain(b);
    if (typeof a !== "object" || typeof b !== "object" || a === null || b === null || list(a) !== list(b)) return false;
    if (list(a)) {
      if (a.length !== b.length) return false;
      for (let i = 0; i < a.length; i++) if (!snake_alike(a[i], b[i])) return false;
      return true;
    }
    for (const k of keys(a)) if (!snake_alike(a[k], has(b, k) ? b[k] : undefined)) return false;
    for (const k of keys(b)) if (!has(a, k) && b[k] !== undefined) return false;
    return true;
  }

  const because = (note) => (note === undefined ? "" : text(note) + ": ");
  function snake_equal(got, want, note) {
    if (!snake_alike(got, want)) throw new Error(because(note) + "expected " + snake_show(want) + ", got " + snake_show(got));
  }
  function snake_ok(v, note) {
    if (!v) throw new Error(because(note) + "expected something true, got " + snake_show(v));
  }
  function snake_throws(f, part) {
    if (typeof f !== "function") throw new TypeError("write it as in throws(() => x.request({ ... }))");
    let e, threw = false;
    try {
      f();
    } catch (x) {
      e = x;
      threw = true;
    }
    if (!threw) throw new Error("expected an error, got none");
    const m = text(e && e.message !== undefined ? e.message : e);
    if (part !== undefined && !m.includes(text(part))) throw new Error("expected an error with " + snake_show(text(part)) + ", got " + snake_show(m));
  }
  function snake_log(...values) {
    call("log", values.map((v) => (typeof v === "string" ? v : v instanceof Error ? text(v) : snake_show(v))).join(" "));
  }

  // Headers as Snake has them, and as a script gets them.
  function snake_several(h) {
    const out = { __proto__: null };
    for (const k of keys(h ?? {})) {
      if (h[k] !== undefined && h[k] !== null) out[k] = (list(h[k]) ? h[k] : [h[k]]).map(text);
    }
    return out;
  }
  function snake_single(m) {
    if (m === "block") return m;
    const h = { __proto__: null };
    for (const k of keys(m.headers)) h[k] = m.headers[k].length === 1 ? m.headers[k][0] : m.headers[k];
    m.headers = h;
    return m;
  }
  function snake_headed(m) {
    return stringify({ ...m, headers: snake_several(m && m.headers) });
  }

  const storage = (area) => Object.freeze({
    get: function snake_get(name) { return snake_ask("get", area, text(name)); },
    set: function snake_set(name, value) { snake_ask("set", area, text(name), value === undefined || value === null ? null : text(value)); },
    names: function snake_names() { return snake_ask("names", area); },
  });
  const own = storage("");
  const x = Object.freeze({
    connection: function snake_connection(c) { return snake_ask("connection", stringify(c ?? {})); },
    request: function snake_request(r) { return snake_single(snake_ask("request", snake_headed(r))); },
    answer: function snake_answer(a) { return snake_single(snake_ask("answer", snake_headed(a))); },
    websocket: function snake_websocket(m) { return snake_ask("websocket", stringify(m ?? {})); },
    message: function snake_message(m) { snake_ask("message", stringify(m ?? {})); },
    arrived: function snake_arrived(a) {
      if (a && a.body === null && !a.error) throw new TypeError("an answer that is not text comes as an error: give it error, not a body");
      snake_ask("arrived", snake_headed(a));
    },
    downloaded: function snake_downloaded(d) { snake_ask("downloaded", stringify(d ?? {})); },
    timer: function snake_timer(t) { snake_ask("timer", stringify(t ?? {})); },
    close: function snake_close(door) { snake_ask("close", text(door)); },
    shared: function snake_shared(name) { return storage(text(name)); },
    storage: own,
    call: function snake_call(name, c, ...args) { return snake_ask("call", text(name), stringify(c ?? {}), stringify(args.map((a) => (a === undefined ? null : [a])))); },
    get started() { return snake_ask("started"); },
    get requests() { return snake_ask("requests").map(snake_single); },
    get sent() { return snake_ask("sent"); },
    get log() { return snake_ask("logged"); },
  });

  const tests = [];
  let begun = false;
  function snake_test(name, f) {
    if (begun) throw new Error("a test cannot be inside another one");
    if (typeof f !== "function") throw new TypeError("write it as in test(\"name\", (x) => { ... })");
    tests.push({ name: text(name), f });
  }

  const give = (name, value) => define(globalThis, name, { value, writable: true, configurable: true });
  give("test", snake_test);
  give("equal", snake_equal);
  give("ok", snake_ok);
  give("throws", snake_throws);
  give("log", snake_log);

  return function snake_run(what, i) {
    begun = true;
    if (what === "names") return stringify(tests.map((t) => t.name));
    const v = tests[i].f(x);
    if (typeof v === "object" && v !== null && typeof v.then === "function") throw new Error("async functions cannot be used");
    return "";
  };
})
