package content

import "unicode/utf8"

// InMessage is Rule.Where for the messages of a WebSocket, Upload those that
// the app sends.
const InMessage = "message"

// Changes reports whether one of the rules may change or block what it is for.
func Changes(rules []*Rule) bool {
	for _, r := range rules {
		if r.Action == Block || r.edits() {
			return true
		}
	}
	return false
}

// EditMessage applies the picked rules to a message, or with cut to its
// start. hit is called once per match.
func EditMessage(rules []*Rule, b []byte, cut bool, hit func(*Rule)) (out []byte, blocked bool) {
	c := newChain(rules, hit, func(p []byte) error { out = append(out, p...); return nil })
	defer c.free()
	c.cut = cut // nothing is put at an end that is not there
	if c.write(b) != nil || c.close() != nil {
		return nil, true
	}
	return out, false
}

// IsText reports whether a message sent as binary is a text all the same, as
// many programs send theirs. With cut it is the start of one.
func IsText(b []byte, cut bool) bool {
	for i := 0; i < len(b); {
		c := b[i]
		if c < ' ' && c != '\n' && c != '\r' && c != '\t' || c == 0x7f {
			return false
		}
		if c < utf8.RuneSelf {
			i++
			continue
		}
		r, n := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && n == 1 {
			return cut && !utf8.FullRune(b[i:])
		}
		i += n
	}
	return len(b) > 0
}
