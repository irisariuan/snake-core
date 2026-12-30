// Package export writes intercepted requests (package inspect) down for other
// tools: as a command line for curl, or as a HAR file. Requests hold passwords
// and what keeps people logged in, so who calls it gives the text only to the
// person, where they ask for it.
package export

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/irisariuan/snake-core/shared/inspect"
)

// Curl is the command that sends the request once more. cmd: for the Windows
// command prompt; otherwise for the shells of the other systems. What sites
// and apps put in a request is quoted, so that none of it is a command. A body
// that the draft has a text for (BodyFormat) is left out: a command cannot hold
// its bytes.
func Curl(d inspect.Draft, cmd bool) string {
	if d.BodyFormat != "" {
		d.Body = ""
	}
	quote, next := posix, " \\\n  "
	if cmd {
		quote, next = windows, " ^\n  "
	}
	// --globoff: [ ] { } in an address are no pattern.
	parts := []string{"curl --globoff --url " + quote(d.URL)}
	if strings.Contains(d.URL, "/.") {
		parts[0] = "curl --globoff --path-as-is --url " + quote(d.URL)
	}
	method := "GET"
	if d.Body != "" {
		method = "POST"
	}
	switch d.Method {
	case method:
	case "HEAD":
		parts = append(parts, "--head")
	default:
		parts = append(parts, "-X "+quote(d.Method))
	}
	kind := false
	for _, l := range d.Headers {
		name, value, _ := strings.Cut(l, ":")
		value = strings.TrimSpace(value)
		switch strings.ToLower(name) {
		case "accept-encoding":
			// curl would print the compressed bytes.
			parts = append(parts, "--compressed")
			continue
		case "content-type":
			kind = true
		}
		if value == "" {
			parts = append(parts, "-H "+quote(name+";")) // how curl is told to send it empty
			continue
		}
		parts = append(parts, "-H "+quote(name+": "+value))
	}
	if d.Body != "" {
		if !kind {
			parts = append(parts, "-H "+quote("content-type:")) // none, not that of a form
		}
		parts = append(parts, "--data-raw "+quote(d.Body))
	}
	return strings.Join(parts, next)
}

// posix quotes for sh, bash and zsh. Whatever is not to be typed is written as
// a code, and so is "!", which some of them take for an earlier command. A
// plain sh does not know codes: it gets another text, but runs nothing of it.
func posix(s string) string {
	// In fish \' is a quote within '…', which would then end elsewhere. It
	// refuses $'…', and runs nothing.
	plain := !strings.Contains(s, `\`)
	for _, r := range s {
		if special(r) {
			plain = false
			break
		}
	}
	if plain {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	var b strings.Builder
	b.WriteString("$'")
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\'':
			b.WriteString(`\047`) // \' ends the text where the shell does not know $'
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x80 && special(r):
			fmt.Fprintf(&b, `\%03o`, r)
		case special(r):
			// As bytes: the shell of macOS (bash 3.2) does not know \u.
			for _, c := range []byte(string(r)) {
				fmt.Fprintf(&b, `\%03o`, c)
			}
		default:
			b.WriteRune(r)
		}
	}
	b.WriteString("'")
	return b.String()
}

// special: a control character, one that changes how a line reads, or "!".
func special(r rune) bool {
	return r < ' ' || r >= 0x7f && r < 0xa0 || r == '!' ||
		r == 0x2028 || r == 0x2029 || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r == 0xfeff
}

var (
	unsafeCmd  = regexp.MustCompile(`[^a-zA-Z0-9\s_\-:=+~'/.',?;*]`)
	percentCmd = regexp.MustCompile(`%([a-zA-Z0-9_])`)
	oddCmd     = regexp.MustCompile(`[^ -~\r\n]`)
	linesCmd   = regexp.MustCompile(`\r?\n|\r`)
)

// windows quotes for cmd.exe the way Chrome's developer tools do (see
// escapeStringWin in their NetworkLogView.ts, where each step is explained):
// it holds in PowerShell too, in that nothing gets out of the quotes. What is
// not ASCII becomes spaces: see CurlLoses.
func windows(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `""`)
	s = unsafeCmd.ReplaceAllString(s, "^$0")
	s = percentCmd.ReplaceAllString(s, "%^$1")
	s = oddCmd.ReplaceAllString(s, " ")
	s = linesCmd.ReplaceAllString(s, "^\n\n")
	return `^"` + s + `^"`
}

// CurlLoses reports whether Curl cannot say all of the request: letters that
// the command prompt has no safe way to write, an end of text, or a body that
// is no text.
func CurlLoses(d inspect.Draft, cmd bool) bool {
	all := d.URL + strings.Join(d.Headers, "") + d.Body
	return d.BodyFormat != "" || strings.Contains(all, "\x00") || cmd && oddCmd.MatchString(all)
}
