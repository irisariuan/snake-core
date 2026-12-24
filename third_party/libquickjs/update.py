#!/usr/bin/env python3
"""Makes this folder from a release of modernc.org/libquickjs (QuickJS in Go).

    python3 update.py "$(go env GOMODCACHE)/modernc.org/libquickjs@v0.16.0"

    go mod tidy

It keeps the systems Snake runs on, and changes one thing: every loop of the
engine can be stopped. QuickJS looks at the time limit only where JavaScript
itself loops or calls. Its built-in functions do not, so that
"a".repeat(1e6).includes("a".repeat(5e5) + "b") or [].concat of an object that
says it has 2**53 elements would go on for minutes or years, and Go cannot end
a goroutine. So the time limit is also looked at

 - when a property is read, looked for, written or deleted, which every such
   loop over an array or object does, and
 - while a text is searched for in another, or long texts are sorted, and
 - by the parsers of JSON and JavaScript.

What cannot be stopped is one eval of code with tens of thousands of
variables: it ends by itself after a few seconds.

And whole numbers (1n) have at most 64 Kbit and regular expressions 16 KB, so
that no single operation on them takes long.

TestStops in shared/extension checks it. A change of the engine that this
script does not expect stops it with an error.
"""
import pathlib
import re
import shutil
import sys

SYSTEMS = ["linux_amd64", "linux_arm64", "linux_arm", "darwin_amd64", "darwin_arm64", "windows"]
# Looked at after this many reads or jumps, or after 4 calls of a built-in
# function, as one of those can take milliseconds.
EVERY = 1000


def once(pattern, new, s):
    s, n = re.subn(pattern, new, s, flags=re.M)
    if n != 1:
        sys.exit(f"{n} matches, not 1: {pattern}")
    return s


def head(s, name, code, first="ctx"):
    """Puts code at the start of a function; CTX in it is its first argument."""
    m = re.search(rf"^func {name}\(tls \*libc\.TLS, ({first}\d*) uintptr[,)].*\{{$", s, re.M)
    if not m:
        sys.exit("no function " + name)
    return s[: m.end()] + "\n\t" + code.replace("CTX", m[1]) + s[m.end():]


def patch(s):
    s = once(r"^const MJS_INTERRUPT_COUNTER_INIT = 10000$", f"const MJS_INTERRUPT_COUNTER_INIT = {EVERY}", s)
    s = once(r"^const MINTERRUPT_COUNTER_INIT = 10000$", f"const MINTERRUPT_COUNTER_INIT = {EVERY}", s)
    poll = "if _js_poll_interrupts(tls, CTX) != 0 {\n\t\treturn %s\n\t}"
    s = head(s, "XJS_GetPropertyInternal", poll % "snakeException()")
    s = head(s, "XJS_HasProperty", poll % "-int32(1)")
    s = head(s, "XJS_DeleteProperty", poll % "-int32(1)")
    # It takes over the value it is given.
    s = head(s, "XJS_SetPropertyInternal", poll.replace("{\n", "{\n\t\tXFreeValue(tls, CTX, val1)\n") % "-int32(1)")

    # The parsers, of JSON and of JavaScript; their first argument has the
    # context.
    parser = poll.replace("CTX", "(*TJSParseState)(unsafe.Pointer(CTX)).Fctx")
    s = head(s, "_json_parse_value", parser % "snakeException()", "s")
    s = head(s, "_next_token", parser % "-int32(1)", "s")

    # Once the time is over every poll throws. The code of a promise takes
    # the exception for itself, and the loop around it would go on otherwise.
    s = once(r"^\t\t\t_JS_ThrowInterrupted\(tls, ctx\)$",
             "\t\t\t(*TJSContext)(unsafe.Pointer(ctx)).Finterrupt_counter = 0\n\t\t\t_JS_ThrowInterrupted(tls, ctx)", s)

    # What one step of the script can make long: calls of built-in functions,
    # arithmetic on whole numbers, and reading a long text as a number or as
    # the name of a property.
    costs = {name: EVERY for name in ("_js_atof", "_JS_ToNumberHintFree", "XJS_JSONStringify")}
    for name in ("_js_call_c_function", "_js_bigint_mul", "_js_bigint_divrem", "_js_bigint_to_string1",
                 "_js_bigint_from_string", "_JS_NewAtomStr"):
        costs[name] = EVERY // 4
    for name, cost in costs.items():
        s = head(s, name, f"snakeOver(tls, CTX, {cost})")
    # Of long texts, which sort compares without a poll.
    s = head(s, "_js_string_compare", f"if snakeOver(tls, CTX, {EVERY // 4}+int32(*(*uint32)(unsafe.Pointer(p1))&0x7fffffff)/256) {{\n\t\treturn 0\n\t}}")

    # Reading a pattern takes the square of its length, in several places.
    s = once(r"^\t(re_bytecode_buf = Xlre_compile\(tls, bp\+\d+, (bp\+\d+), int32\(64\), str, (\S+), re_flags, ctx1\))$",
             "\t" + r"""if \3 > 16<<10 {
\t\tre_bytecode_buf = 0
\t\tcopy(unsafe.Slice((*byte)(unsafe.Pointer(\2)), 64), "the pattern is longer than 16 KB\\x00")
\t} else {
\t\t\1
\t}""", s)

    # normalize and localeCompare take the square of the length of a run of
    # combining marks. Text has a few in a row; Unicode's own Stream-Safe Text
    # Format allows 30. In a longer run each 256 are put in order by
    # themselves.
    i = s.index("\nfunc _sort_cc(")
    s = s[:i] + s[i:].replace("\t\t\tfor j < len1 {\n", "\t\t\tfor j < len1 && j-start < 256 {\n", 1)
    i = s.index("\nfunc Xunicode_normalize(")
    s = s[:i] + s[i:].replace("\tfor starter_pos >= 0 {\n", "\tfor starter_pos >= 0 {\n\t\tif starter_pos < out_len-256 {\n\t\t\tgoto next\n\t\t}\n", 1)
    if s.count("j-start < 256") != 1 or s.count("starter_pos < out_len-256") != 1:
        sys.exit("unicode_normalize")

    # The search of replace and split: with the context, and stopping.
    s = once(r"^func _string_indexof\(tls \*libc\.TLS, p1 uintptr, p2 uintptr, from int32\) \(r int32\) \{$",
             "func _string_indexof(tls *libc.TLS, ctx uintptr, p1 uintptr, p2 uintptr, from int32) (r int32) {", s)
    s = once(r"^(\t\t)(if !\(_string_cmp\(tls, p1, p2, j\+int32\(1\), int32\(1\), len2-int32\(1\)\) != 0\) \{)$",
             r"\1if snakeOver(tls, ctx, len2/256+1) {\n\1\treturn -int32(1)\n\1}\n\1\2", s)
    for name, call in (("_js_string_replace", "pos = _string_indexof(tls, "), ("_js_string_split", "e = int64(_string_indexof(tls, ")):
        i = s.index(f"\nfunc {name}(")
        ctx = re.match(r"\nfunc \w+\(tls \*libc\.TLS, (ctx\d*) ", s[i:])[1]
        j = s.index(call, i)
        if s.count(call) != 1 or s.find("\nfunc ", i + 1) < j:
            sys.exit("the search in " + name)
        s = s[: j + len(call)] + ctx + ", " + s[j + len(call):]
    # The search of indexOf and lastIndexOf, and of includes.
    line = "\t\t\tif !(_string_cmp(tls, p1, p11, i, 0, v_len) != 0) {\n"
    for name in ("_js_string_indexOf", "_js_string_includes"):
        i = s.index(f"\nfunc {name}(")
        ctx = re.match(r"\nfunc \w+\(tls \*libc\.TLS, (ctx\d*) ", s[i:])[1]
        j = s.index(line, i)
        if s.find("\nfunc ", i + 1) < j:
            sys.exit("the search in " + name)
        s = s[:j] + f"\t\t\tif snakeOver(tls, {ctx}, v_len/256+1) {{\n\t\t\t\tbreak\n\t\t\t}}\n" + s[j:]
    if s.count(line) != 2:
        sys.exit("another search")

    # One operation on whole numbers takes the square of their length, and
    # cannot be stopped: at most 64 Kbit instead of 1 Mbit.
    i = s.index("\nfunc _js_bigint_new(")
    s = s[:i] + once(r"^\tif len1 > libc\.Int32FromInt32\(1024\)\*libc\.Int32FromInt32\(1024\)/",
                     "\tif len1 > libc.Int32FromInt32(64)*libc.Int32FromInt32(1024)/", s[i:])

    # The value of an exception is written differently for 32 bits.
    m = re.search(r"^func XJS_ThrowOutOfMemory\(.*?^(\treturn .*?)^\}", s, re.M | re.S)
    return s + f"""
func snakeException() (r TJSValue) {{
{m[1]}}}

// snakeOver counts work of n steps and reports whether the time is over. It
// throws nothing: the caller ends with any result, and the next poll throws.
func snakeOver(tls *libc.TLS, ctx uintptr, n int32) bool {{
	c := &(*TJSContext)(unsafe.Pointer(ctx)).Finterrupt_counter
	if *c > n {{
		*c -= n
		return false
	}}
	rt := (*TJSContext)(unsafe.Pointer(ctx)).Frt
	h := (*TJSRuntime)(unsafe.Pointer(rt)).Finterrupt_handler
	if h != 0 && (*(*func(*libc.TLS, uintptr, uintptr) int32)(unsafe.Pointer(&struct{{ uintptr }}{{h}})))(tls, rt, (*TJSRuntime)(unsafe.Pointer(rt)).Finterrupt_opaque) != 0 {{
		*c = 0
		return true
	}}
	*c = {EVERY}
	return false
}}
"""


src, here = pathlib.Path(sys.argv[1]), pathlib.Path(__file__).parent
for f in here.glob("*.go"):
    f.unlink()
for name in ["etc.go", "libquickjs.go", "libquickjs_windows.go", "types_linux.go", "types_other.go", "LICENSE", "LICENSE-LIBQUICKJS"]:
    shutil.copyfile(src / name, here / name)
for system in SYSTEMS:
    f = f"ccgo_{system}.go"
    s = patch((src / f).read_text())
    s = s.replace(", DO NOT EDIT.", ", changed by update.py. DO NOT EDIT.", 1)
    (here / f).write_text(s)
libc = re.search(r"^\tmodernc\.org/libc (\S+)$", (src / "go.mod").read_text(), re.M)[1]
(here / "go.mod").write_text(f"module modernc.org/libquickjs\n\ngo 1.26.0\n\nrequire modernc.org/libc {libc}\n")
