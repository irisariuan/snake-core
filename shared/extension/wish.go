package extension

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/net/idna"

	"github.com/irisariuan/snake-hiss/match"
)

// An extension asks for more than its answers in lines at the top of its code,
// in comments before anything else:
//
//	// @storage                 values of its own, on this device
//	// @storage icloud          the same on all Apple devices of the person
//	// @shared ads              values it shares with the extensions that ask
//	// @shared ads icloud       for the same name
//	// @download list https://example.com/list.txt every 6h
//	// @timer tidy every 10m     a call of function timer every 10 minutes
//	// @network example.com      requests to the sites of this rule, written as
//	// @network !my.example.com  those of a policy, here with one left out
//	// @message to sorter       messages to an extension, which has to ask for
//	// @message from reader     those
//	// @trigger lesson_done(subject: text)   a trigger for the rules (names.go)
//
// Each is a door: closed until the person of this device opens it. The names
// of the doors are what the permission is kept by, so one that asks for
// something else is another door.

// Wish is one thing that an extension asks for.
type Wish struct {
	// Door names it: two wishes with one name are the same.
	Door string `json:"door"`
	Kind string `json:"kind"` // see the constants
	// Name is that of the shared storage, the download, the timer, or the other
	// extension.
	Name string `json:"name,omitempty"`
	// ICloud: the storage is meant for all devices of the person.
	ICloud bool   `json:"icloud,omitempty"`
	URL    string `json:"url,omitempty"`   // of a download
	Every  int    `json:"every,omitempty"` // of a download or a timer, in minutes
	Host   string `json:"host,omitempty"`  // of a download
	// Sites is the rule for the sites of the network, as policies have them.
	Sites string `json:"sites,omitempty"`
}

const (
	WishStorage  = "storage"
	WishShared   = "shared"
	WishDownload = "download"
	WishTimer    = "timer"
	WishNetwork  = "network"
	WishTo       = "to"
	WishFrom     = "from"
	// WishTrigger starts rules. Name is that of the trigger.
	WishTrigger = "trigger"
	// WishExcept is a site that the network leaves out. No door: it counts
	// whatever the person opens.
	WishExcept = "except"
)

const (
	wishesMost   = 32
	downloadsMax = 8
	timersMax    = 4
	everyLeast   = time.Hour
	timerLeast   = 5 * time.Minute
	everyMost    = 30 * 24 * time.Hour
)

var wishLine = regexp.MustCompile(`^//[ \t]*@(storage|shared|download|timer|network|message)(?:[ \t]+(.*))?$`)

// Wishes reads what code asks for. The error is the first line that asks for
// something that there is not; the others are given all the same.
func Wishes(code string) (out []Wish, err *Error) {
	had := map[string]bool{}
	places := map[string]string{} // a storage is here or in iCloud, not both
	downloads, timers := 0, 0
	for i, l := range head(code) {
		m := wishLine.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		w, bad := wishOf(m[1], m[2])
		if strings.ContainsFunc(l, func(r rune) bool { return r != '\t' && !unicode.IsPrint(r) }) {
			// The person is asked with these words: signs that turn the
			// direction of a text, for one, would show others.
			bad = errors.New("there is a sign in this line that cannot be seen")
		}
		if bad == nil {
			switch {
			case had[w.Door]:
				continue
			case len(out) == wishesMost:
				bad = fmt.Errorf("an extension can ask for %d things at most", wishesMost)
			case w.Kind == WishDownload && downloads == downloadsMax:
				bad = fmt.Errorf("an extension can have %d downloads at most", downloadsMax)
			case w.Kind == WishTimer && timers == timersMax:
				bad = fmt.Errorf("an extension can have %d timers at most", timersMax)
			case w.Kind == WishStorage, w.Kind == WishShared, w.Kind == WishDownload, w.Kind == WishTimer:
				place := w.Kind + " " + match.ExtensionKey(w.Name)
				if places[place] != "" {
					bad = errors.New("this name is there twice with different words behind it")
				}
				places[place] = w.Door
			}
		}
		if bad != nil {
			if err == nil {
				err = &Error{Kind: Code, Message: bad.Error(), Line: i + 1, Column: 1}
			}
			continue
		}
		switch w.Kind {
		case WishDownload:
			downloads++
		case WishTimer:
			timers++
		}
		had[w.Door] = true
		out = append(out, w)
	}
	all, bad := Declares(code)
	if err == nil {
		err = bad
	}
	for _, d := range all {
		if d.Trigger {
			out = append(out, Wish{Door: WishTrigger + " " + d.Name, Kind: WishTrigger, Name: d.Name})
		}
	}
	return out, err
}

// head are the lines of code before the first that is no comment of one line,
// by what JavaScript takes for the end of a line.
func head(code string) (out []string) {
	code = strings.TrimPrefix(code, "\uFEFF")
	for code != "" {
		end := strings.IndexAny(code, "\n\r\u2028\u2029")
		l, rest := code, ""
		if end >= 0 {
			l = code[:end]
			rest = code[end:]
			switch {
			case strings.HasPrefix(rest, "\r\n"):
				rest = rest[2:]
			case rest[0] == '\n' || rest[0] == '\r':
				rest = rest[1:]
			default:
				rest = rest[len("\u2028"):]
			}
		}
		l = strings.Trim(l, " \t")
		if l != "" && !strings.HasPrefix(l, "//") {
			break
		}
		out = append(out, l)
		code = rest
	}
	return out
}

func wishOf(word, rest string) (w Wish, err error) {
	args := strings.Fields(rest)
	cloud := func(from int) error {
		switch {
		case len(args) == from:
			return nil
		case len(args) == from+1 && args[from] == "icloud":
			w.ICloud = true
			return nil
		}
		return fmt.Errorf("behind @%s only icloud can stand", word)
	}
	name := func(s string) error {
		w.Name = s
		return CheckName(s)
	}
	switch word {
	case "storage":
		w.Kind = WishStorage
		err = cloud(0)
	case "shared":
		w.Kind = WishShared
		if len(args) == 0 {
			return w, errors.New("name the storage, as in @shared ads")
		}
		if err = name(args[0]); err == nil {
			err = cloud(1)
		}
	case "network":
		w.Kind = WishNetwork
		var p match.Pattern
		if p, err = sites(rest); err != nil {
			return w, err
		}
		if w.Sites = p.Raw; p.Negate {
			w.Kind = WishExcept
		}
	case "download":
		w.Kind = WishDownload
		if len(args) != 4 || args[2] != "every" {
			return w, errors.New("write it as in @download list https://example.com/list.txt every 6h")
		}
		if err = name(args[0]); err != nil {
			return w, err
		}
		var u *url.URL
		if u, err = Address(args[1]); err != nil {
			return w, err
		}
		w.URL, w.Host = u.String(), u.Hostname()
		w.Every, err = minutes(args[3], everyLeast, "say how often in hours or days, from 1h to 30d, as in every 6h")
	case "timer":
		w.Kind = WishTimer
		if len(args) != 3 || args[1] != "every" {
			return w, errors.New("write it as in @timer tidy every 10m")
		}
		if err = name(args[0]); err != nil {
			return w, err
		}
		w.Every, err = minutes(args[2], timerLeast, "say how often in minutes, hours or days, from 5m to 30d, as in every 10m")
	case "message":
		if len(args) != 2 || args[0] != "to" && args[0] != "from" {
			return w, errors.New("write it as in @message to sorter, or @message from reader")
		}
		w.Kind = args[0]
		err = name(args[1])
	}
	w.Door = w.door()
	return w, err
}

func (w Wish) door() string {
	parts := []string{w.Kind}
	switch w.Kind {
	case WishDownload:
		parts = append(parts, match.ExtensionKey(w.Name), w.URL, strconv.Itoa(w.Every))
	case WishTimer:
		parts = append(parts, match.ExtensionKey(w.Name), strconv.Itoa(w.Every))
	case WishNetwork, WishExcept:
		parts = append(parts, w.Sites)
	case WishShared, WishTo, WishFrom:
		parts = append(parts, match.ExtensionKey(w.Name))
	}
	if w.ICloud {
		parts = append(parts, "icloud")
	}
	return strings.Join(parts, " ")
}

// minutes reads how often something is to be; why is what is wrong else.
func minutes(s string, least time.Duration, why string) (int, error) {
	bad := errors.New(why)
	if s == "" {
		return 0, bad
	}
	unit := map[byte]time.Duration{'m': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour}[s[len(s)-1]]
	i, err := strconv.Atoi(s[:len(s)-1])
	if err != nil || unit == 0 || unit < time.Hour && least >= time.Hour || i < 1 || i > 1000 {
		return 0, bad
	}
	d := time.Duration(i) * unit
	if d < least || d > everyMost {
		return 0, bad
	}
	return int(d / time.Minute), nil
}

// sites reads the rule of a @network line: one for names, without a command.
func sites(rule string) (match.Pattern, error) {
	rule = strings.TrimSpace(rule)
	if match.StripComment(rule) == "" {
		return match.Pattern{}, errors.New("name the sites, as in @network example.com")
	}
	p, err := match.Parse(rule)
	if err != nil {
		return p, err
	}
	if m := p.Mistake(); m != "" {
		return p, errors.New(m)
	}
	switch p.Kind {
	case match.Suffix, match.Subdomains, match.Exact, match.Glob, match.Keyword, match.Expression:
		if strings.Contains(match.StripComment(rule), "/") {
			return p, errors.New("name only the site, without https:// and a path")
		}
	case match.Regex:
	default:
		return p, errors.New("only sites can stand here, without a command")
	}
	if p.Drop || p.Session || p.To != "" {
		return p, errors.New("only sites can stand here, without a command")
	}
	return p, nil
}

// Reach is what the open wishes of an extension let it reach: the engine of
// the policies' rules says whether a site is among them.
func Reach(open []Wish) *match.Set {
	var rules []string
	for _, w := range open {
		if w.Kind == WishNetwork || w.Kind == WishExcept {
			rules = append(rules, w.Sites)
		}
	}
	return match.MustCompile(rules)
}

// Reaches says whether a site, a name in lower case, is among those of set.
func Reaches(set *match.Set, name string) bool {
	return len(set.Include) > 0 && set.MatchAny(name).Matched
}

// site is the name of a site as connections use it. No address: a certificate
// for one is rare, and those at home are not for extensions.
func site(s string) (string, error) {
	bad := fmt.Errorf("%q is no name of a site, as in api.example.com", short(s))
	if _, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return "", errors.New("name a site, not an address")
	}
	h, err := idna.Lookup.ToASCII(strings.TrimSuffix(s, "."))
	if err != nil || !strings.Contains(h, ".") || len(h) > 253 || strings.ContainsAny(h, "*/:@ ") {
		return "", bad
	}
	last := h[strings.LastIndexByte(h, '.')+1:]
	if last == "" || last[0] >= '0' && last[0] <= '9' { // 127.1 is an address too
		return "", bad
	}
	return strings.ToLower(h), nil
}

// Address reads the address of a download or a request: HTTPS at its usual
// port, with nothing that could lead elsewhere.
func Address(s string) (*url.URL, error) {
	if len(s) > 8<<10 || strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return nil, errors.New("the address cannot be read")
	}
	u, err := url.Parse(s)
	if err != nil || u.Opaque != "" {
		return nil, errors.New("the address cannot be read")
	}
	if u.Scheme != "https" {
		return nil, errors.New("only addresses with https:// can be used")
	}
	if u.User != nil {
		return nil, errors.New("an address with a user name cannot be used")
	}
	if p := u.Port(); p != "" && p != "443" {
		return nil, errors.New("only the usual port of https can be used")
	}
	h, err := site(u.Hostname())
	if err != nil {
		return nil, err
	}
	u.Host, u.Fragment, u.RawFragment = h, "", ""
	return u, nil
}

// Area is the name of the storage behind a wish of the extension called
// name, "" if it is about something else.
func (w Wish) Area(name string) string {
	var a string
	switch w.Kind {
	case WishStorage:
		a = "own/" + match.ExtensionKey(name)
	case WishShared:
		a = "shared/" + match.ExtensionKey(w.Name)
	default:
		return ""
	}
	if w.ICloud {
		a = cloudArea + a
	}
	return a
}

const cloudArea = "icloud/"

// InCloud says whether a storage is meant for all devices of the person.
func InCloud(area string) bool { return strings.HasPrefix(area, cloudArea) }
