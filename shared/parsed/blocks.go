package parsed

import (
	"strings"
	"unicode/utf8"
)

// A block ends with the line that reaches blockLines or blockMax. Only one
// with a very long line ends within it, at blockMost.
const (
	blockLines = 80
	blockMax   = 4 << 10
	blockMost  = 3 * blockMax
)

// blocks cuts a text into the pieces that are drawn at once.
func blocks(runs []Run) [][]Run {
	var out [][]Run
	var now []Run
	size, lines := 0, 0
	for _, r := range runs {
		for s := r.Text; s != ""; {
			end := strings.IndexByte(s, '\n') + 1
			line := end > 0
			if !line {
				end = len(s)
			}
			full := size+end > blockMost
			if full {
				line = false
				for end = blockMost - size; end > 0 && !utf8.RuneStart(s[end]); end-- {
				}
			}
			if end > 0 {
				if n := len(now) - 1; n >= 0 && now[n].Kind == r.Kind {
					now[n].Text += s[:end]
				} else {
					now = append(now, Run{r.Kind, s[:end]})
				}
				size += end
				s = s[end:]
			}
			if line {
				lines++
			}
			if full || line && (lines == blockLines || size >= blockMax) {
				out = append(out, now)
				now, size, lines = nil, 0, 0
			}
		}
	}
	if now != nil {
		out = append(out, now)
	}
	return out
}

func rawBlocks(s string) []string {
	var out []string
	for _, b := range blocks([]Run{{Text: s}}) {
		out = append(out, b[0].Text)
	}
	return out
}
