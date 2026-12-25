package config

import (
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/irisariuan/snake-core/shared/match"
)

// AppRule matches the program that opened a connection.
//
//	/Applications/Safari.app   a path: that file, or everything inside that folder or bundle
//	/opt/tools/*/bin/curl      a path with *, ? and [a-z] (within one path element)
//	folder:/Users/me/Tools     every program inside that folder, at any depth
//	exact:/usr/bin/curl        that file only (not a folder or bundle around it)
//	where:/Users/*/Downloads/**   the program's full path, ignoring case:
//	where:~/node_modules/          * ? [a-z] within one folder name, ** any
//	where:re:^/opt/(a|b)/bin/      number of folders; ~text the path contains
//	                               text; re:regex a regular expression (RE2)
//	name:curl  or  curl        the executable's file name, any folder, ignoring case
//	name:Google Chrome*        a name rule in the format of snake's rule lists
//	name:~chrome                 (package match, text rules): * ? [a-z] wildcards,
//	name:/^python3(\.\d+)?$/      ~keyword, /regex/ or re:regex, =exact
//	pid:4321                   the process with this id (while it runs: ids are reused)
//	id:com.apple.Safari        the app's bundle or package id, where the platform has one
//	device:phone               a device connected to this computer's snakey server
//	device:~ipad                 (Server.Devices, by name), in the format of name:
//	device:02:00:00:00:00:01     on a router: a device of its network, by hardware
//	                             address, address or range (App.HW, App.Addr)
//	group:Kids                 a router's devices of this group (Network.Groups)
//	children:/Applications/iTerm.app   also every program that app started, and what those started
//	children:name:code                 (children: goes in front of any of the forms above)
//	children[depth=2]:name:code        only down to that many steps: 1 is what the app starts
//	                                   itself, 2 also what those start; without depth= no limit.
//	                                   Every program in between counts as a step, a shell too
//
// Options may come first, separated by ; or , ("app[tag=safari]:/Appl..."
// in the apps' rule text, where the word app is not part of the rule):
//
//	[tag=safari]:/Applications/Safari.app    a name for the app, which site
//	                                         rules use (see AppSite); apps
//	                                         with the same tag are a group
//	[tag=safari;route=false]:/Applications/Safari.app
//	                                         only named: the policy takes no
//	                                         more of the app than its site
//	                                         rules say. route=true, the
//	                                         default, is a rule as without
//	                                         options
//
// Without children: a rule covers a program by its own file (a helper
// inside the app's bundle is covered by the bundle's path) and the
// services the system runs on the app's behalf (App.Owners), but not a
// program from elsewhere that the app starts (a shell's curl, an
// editor's git).
//
// Names and ids compare without regard to case. Paths compare exactly,
// except on Windows (see Fold).
type AppRule struct {
	Raw  string
	Kind string // path | name | id | pid
	Glob bool
	Val  string
	// Name is the compiled rule of a name rule.
	Name match.TextPattern
	// HW and Net are the hardware address, or the address or range, that a
	// device: rule names, if it names one.
	HW  string
	Net netip.Prefix
	// PID is the process id of a pid rule.
	PID int
	// Where is the compiled pattern of a where: rule.
	Where *regexp.Regexp
	// Children: the rule also covers programs started by a program it
	// covers (App.Parents).
	Children bool
	// Depth is how many steps down Children goes: 1 for the programs the
	// app starts itself; 0 for no limit.
	Depth int
	// Tag is the app's name for site rules, in lower case ("" for none).
	Tag string
	// Limited (route=false): the rule only names the app.
	Limited bool
}

// App rule kinds.
const (
	AppPath = "path"
	AppName = "name"
	AppID   = "id"
	AppPID  = "pid"
	// AppFolder: programs inside a folder, not the folder itself.
	AppFolder = "folder"
	// AppExact: one file.
	AppExact = "exact"
	// AppWhere: a pattern over the whole path.
	AppWhere = "where"
	// AppDevice: a device connected to this computer's server.
	AppDevice = "device"
	// AppGroup: a device of one of a router's groups (Network.Groups).
	AppGroup = "group"
)

// ParseApp parses one app rule, with or without options.
func ParseApp(raw string) (AppRule, error) {
	s := strings.TrimSpace(raw)
	opts, rest, ok, err := cutOptions(s)
	if err != nil {
		return AppRule{Raw: s}, fmt.Errorf("app rule %q: %w", raw, err)
	}
	if !ok {
		return parseAppRule(raw)
	}
	r, err := parseAppRule(rest)
	r.Raw, r.Tag, r.Limited = s, opts.tag, opts.route == "false"
	return r, err
}

// parseAppRule parses an app rule without options.
func parseAppRule(raw string) (AppRule, error) {
	s := strings.TrimSpace(raw)
	r := AppRule{Raw: s}
	depth, rest, ok, err := cutChildren(s)
	if err != nil {
		return r, fmt.Errorf("app rule %q: %w", raw, err)
	}
	if ok {
		r.Children, r.Depth, s = true, depth, rest
	}
	lo := strings.ToLower(s)
	switch {
	case s == "":
		return r, fmt.Errorf("empty app rule")
	case strings.HasPrefix(lo, "id:"):
		r.Kind, r.Val = AppID, strings.ToLower(strings.TrimSpace(s[3:]))
	case strings.HasPrefix(lo, "pid:"):
		n, err := strconv.Atoi(strings.TrimSpace(s[4:]))
		if err != nil || n <= 0 {
			return r, fmt.Errorf("app rule %q: a process id is a number above 0", raw)
		}
		r.Kind, r.PID, r.Val = AppPID, n, strconv.Itoa(n)
		return r, nil
	case strings.HasPrefix(lo, "name:"):
		return parseName(r, strings.TrimSpace(s[5:]), raw)
	case strings.HasPrefix(lo, "device:"):
		if r.Children {
			return r, fmt.Errorf("app rule %q: a device starts no programs; leave out children:", raw)
		}
		text := strings.TrimSpace(s[7:])
		p, err := match.ParseText(text)
		if err != nil || text == "" {
			return r, fmt.Errorf("app rule %q: write the device's name after device:", raw)
		}
		r.Kind, r.Val, r.Name = AppDevice, p.Value, p
		r.Glob = p.Kind != match.Exact
		if !r.Glob {
			r.HW, r.Net, _ = readDevice(r.Val)
		}
		return r, nil
	case strings.HasPrefix(lo, "group:") && !r.Children && strings.TrimSpace(s[6:]) != "":
		// Without a name, or for programs that it started, it stays the name
		// of a program, as in settings from before there were groups.
		r.Kind, r.Val = AppGroup, strings.TrimSpace(s[6:])
		return r, nil
	case strings.HasPrefix(lo, "folder:"), strings.HasPrefix(lo, "exact:"):
		i := strings.IndexByte(s, ':')
		v := strings.TrimSpace(s[i+1:])
		if !isPath(v) {
			return r, fmt.Errorf("app rule %q: write a full path, such as %s/Users/me/Tools", raw, lo[:i+1])
		}
		r.Kind, r.Val = lo[:i], cleanPath(v)
		if r.Val == "/" {
			return r, fmt.Errorf("app rule %q matches nothing useful", raw)
		}
		if strings.ContainsAny(r.Val, "*?[") {
			return r, fmt.Errorf("app rule %q: for a pattern, use where:", raw)
		}
		return r, nil
	case strings.HasPrefix(lo, "where:"):
		return parseWhere(r, strings.TrimSpace(s[6:]), raw)
	case strings.HasPrefix(lo, "path:"):
		r.Kind, r.Val = AppPath, cleanPath(strings.TrimSpace(s[5:]))
	case isPath(s):
		r.Kind, r.Val = AppPath, cleanPath(s)
	default:
		return parseName(r, s, raw)
	}
	if r.Val == "" || r.Val == "/" {
		return r, fmt.Errorf("app rule %q matches nothing useful", raw)
	}
	r.Glob = strings.ContainsAny(r.Val, "*?[")
	if r.Glob {
		// path.Match only reports a bad pattern once it reaches the bad
		// part, so test against text that cannot end the match early.
		if _, err := path.Match(r.Val, r.Val); err != nil {
			return r, fmt.Errorf("app rule %q: bad pattern", raw)
		}
	}
	return r, nil
}

// parseName reads a name rule: the rule format of snake's lists.
func parseName(r AppRule, text, raw string) (AppRule, error) {
	p, err := match.ParseText(text)
	if err != nil {
		return r, fmt.Errorf("app rule %q: %v", raw, err)
	}
	if p.Kind != match.Regex && strings.ContainsAny(p.Value, `/\`) {
		return r, fmt.Errorf("app rule %q: a name has no folder; write the full path instead", raw)
	}
	r.Kind, r.Val, r.Name = AppName, p.Value, p
	r.Glob = p.Kind != match.Exact
	return r, nil
}

// parseWhere reads a where: rule: a pattern over the whole path.
func parseWhere(r AppRule, text, raw string) (AppRule, error) {
	var expr string
	lo := strings.ToLower(text)
	switch {
	case text == "":
		return r, fmt.Errorf("app rule %q: a pattern after where:", raw)
	case strings.HasPrefix(lo, "re:"):
		expr = strings.TrimSpace(text[3:])
	case strings.HasPrefix(text, "~"):
		kw := cleanSlashes(text[1:])
		if kw == "" {
			return r, fmt.Errorf("app rule %q: text after ~", raw)
		}
		expr = regexp.QuoteMeta(kw)
	case isPath(text):
		g, err := pathGlob(cleanPath(text))
		if err != nil {
			return r, fmt.Errorf("app rule %q: %v", raw, err)
		}
		expr = g
	default:
		return r, fmt.Errorf("app rule %q: after where: write a path pattern (/Users/*/Downloads/**), ~text or re:regex", raw)
	}
	re, err := match.CompileRegexp("(?i)", expr)
	if err != nil || expr == "" {
		return r, fmt.Errorf("app rule %q: bad pattern", raw)
	}
	r.Kind, r.Val, r.Where, r.Glob = AppWhere, text, re, true
	return r, nil
}

// pathGlob turns a path pattern into a regular expression: * ? and
// [...] stay within one folder name, ** spans any number of folders.
func pathGlob(g string) (string, error) {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(g); i++ {
		switch c := g[i]; c {
		case '*':
			if i+1 < len(g) && g[i+1] == '*' {
				for i+1 < len(g) && g[i+1] == '*' {
					i++
				}
				b.WriteString(`.*`)
			} else {
				b.WriteString(`[^/]*`)
			}
		case '?':
			b.WriteString(`[^/]`)
		case '[':
			end := strings.IndexByte(g[i+1:], ']')
			if end <= 0 {
				return "", fmt.Errorf("[ without ]")
			}
			set := g[i+1 : i+1+end]
			if strings.HasPrefix(set, "!") {
				set = "^" + set[1:]
			}
			b.WriteString("[" + strings.ReplaceAll(set, `\`, `\\`) + "]")
			i += end + 1
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	return b.String(), nil
}

// cleanSlashes uses forward slashes.
func cleanSlashes(s string) string { return strings.ReplaceAll(s, `\`, "/") }

// isPath: absolute Unix path, or a Windows drive or UNC path.
func isPath(s string) bool {
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, `\\`) {
		return true
	}
	return len(s) >= 3 && s[1] == ':' && (s[2] == '\\' || s[2] == '/')
}

// cleanPath uses forward slashes and drops a trailing one.
func cleanPath(s string) string {
	s = strings.ReplaceAll(s, `\`, "/")
	for len(s) > 1 && strings.HasSuffix(s, "/") {
		s = s[:len(s)-1]
	}
	return s
}

// App is what the platform found out about a connection's program.
type App struct {
	PID  int    `json:"pid,omitempty"`
	Path string `json:"path,omitempty"` // executable path
	ID   string `json:"id,omitempty"`   // bundle or package id, if known
	// Parents are the executable paths of the programs that started
	// this one: its parent first, then that one's parent, and so on,
	// where the platform can tell.
	Parents []string `json:"parents,omitempty"`
	// ParentSteps says for each of Parents how many steps above this
	// program it is (1: it started this one). Parents leaves out programs
	// whose path is unknown, and they count as steps too. nil: none is
	// left out.
	ParentSteps []int `json:"-"`
	// ParentPIDs are the process ids of the programs that started this
	// one, parent first (all of them, also where a path is unknown).
	ParentPIDs []int `json:"parent_pids,omitempty"`
	// Owners are the apps this program works for without being
	// started by them: the system starts an app's services itself (on
	// macOS: XPC services, the web processes of a browser built on
	// WebKit). Executable paths of those apps' main programs; an app
	// that is among Parents is not listed again.
	Owners []string `json:"owners,omitempty"`
	// Fold: compare paths without regard to case (Windows).
	Fold bool `json:"-"`
	// Device names the device a connection came from through this
	// computer's snakey server (Server): set for those only,
	// with nothing else. On a router it tells the devices of its network
	// apart (Devices.App).
	Device string `json:"device,omitempty"`
	// HW and Addr are the device's hardware address ("" when unknown) and
	// address on a router's network.
	HW   string     `json:"-"`
	Addr netip.Addr `json:"-"`
	// Groups are the groups of a router that the device is in.
	Groups []string `json:"-"`
}

// Known reports whether anything is known about the app.
func (a App) Known() bool { return a.Path != "" || a.ID != "" || a.Device != "" }

// Name is the executable's file name.
func (a App) Name() string {
	p := cleanPath(a.Path)
	return p[strings.LastIndexByte(p, '/')+1:]
}

// Match reports whether the rule covers the app: by itself, through
// an app it works for (Owners: a service the system runs for the app is
// part of the app, with or without children:), or, for a children:
// rule, through one of the programs that started it, at most Depth steps
// up. Owners and parents are known by their path only, so an id: rule
// covers neither.
func (r AppRule) Match(a App) bool {
	if r.matchOne(a) {
		return true
	}
	// A service the system started itself has no parents. Something
	// a service started is a child again: children: decides. The service
	// is at the top of the chain, so all of the chain counts. (macOS keeps
	// no parent for a program whose parent has ended: it looks like such a
	// service, and what it starts like a program the app started.)
	if r.Children && r.reaches(a.steps()) || !r.Children && len(a.Parents) == 0 {
		for _, p := range a.Owners {
			if r.matchOne(App{Path: p, Fold: a.Fold}) {
				return true
			}
		}
	}
	if r.Children && r.Kind == AppPID {
		for i, p := range a.ParentPIDs {
			if p == r.PID {
				return r.reaches(i + 1)
			}
		}
		return false
	}
	if r.Children {
		for i, p := range a.Parents {
			if !r.reaches(a.step(i)) {
				break
			}
			if r.matchOne(App{Path: p, Fold: a.Fold}) {
				return true
			}
		}
	}
	return false
}

// reaches reports whether a children: rule covers programs that many
// steps below the app.
func (r AppRule) reaches(steps int) bool { return r.Depth == 0 || steps <= r.Depth }

// step is how many steps above the app Parents[i] is.
func (a App) step(i int) int {
	if i < len(a.ParentSteps) {
		return a.ParentSteps[i]
	}
	return i + 1
}

// steps is how many programs are known above the app.
func (a App) steps() int {
	n := len(a.ParentPIDs)
	if k := len(a.Parents); k > 0 {
		n = max(n, a.step(k-1))
	}
	return n
}

func (r AppRule) matchOne(a App) bool {
	switch r.Kind {
	case AppDevice:
		return a.Device != "" && (r.Name.Match(a.Device) || r.HW != "" && r.HW == a.HW || a.Addr.IsValid() && r.Net.Contains(a.Addr))
	case AppGroup:
		return slices.Contains(a.Groups, r.Val)
	case AppID:
		return a.ID != "" && globOrEq(r, strings.ToLower(a.ID))
	case AppName:
		n := a.Name()
		if n == "" {
			return false
		}
		// On Windows "name:curl" also means curl.exe.
		if a.Fold && len(n) > 4 && strings.EqualFold(n[len(n)-4:], ".exe") && r.Name.Match(n[:len(n)-4]) {
			return true
		}
		return r.Name.Match(n)
	case AppPID:
		return a.PID != 0 && a.PID == r.PID
	case AppFolder, AppExact:
		p, v := cleanPath(a.Path), r.Val
		if p == "" {
			return false
		}
		if a.Fold {
			p, v = strings.ToLower(p), strings.ToLower(v)
		}
		if r.Kind == AppExact {
			return p == v
		}
		return strings.HasPrefix(p, v+"/")
	case AppWhere:
		p := cleanPath(a.Path)
		return p != "" && r.Where != nil && r.Where.MatchString(p)
	case AppPath:
		p, v := cleanPath(a.Path), r.Val
		if p == "" {
			return false
		}
		if a.Fold {
			p, v = strings.ToLower(p), strings.ToLower(v)
		}
		if !r.Glob {
			return p == v || strings.HasPrefix(p, v+"/")
		}
		// A pattern covers the path itself or any folder above it.
		for q := p; ; {
			if ok, _ := path.Match(v, q); ok {
				return true
			}
			i := strings.LastIndexByte(q, '/')
			if i <= 0 {
				return false
			}
			q = q[:i]
		}
	}
	return false
}

func globOrEq(r AppRule, s string) bool {
	if !r.Glob {
		return r.Val == s
	}
	ok, _ := path.Match(r.Val, s)
	return ok
}
