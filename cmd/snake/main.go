// Command snake controls the snake helper from a terminal. It talks to
// the helper's API on its unix socket, the same way the app does, so it
// works for the user the helper's socket belongs to without sudo.
//
//	snake status                     state, mode, tunnels, totals
//	snake start | stop               start or stop routing
//	snake mode [isolated|connected]  show or set the mode
//	snake policies                   list policies
//	snake enable|disable <policy>    turn a policy on or off (id or name)
//	snake tunnels                    list tunnels
//	snake check <tunnel>             does it answer, how fast, where it comes out
//	snake import <file> [-name N] [-user U]   add a WireGuard .conf or an OpenVPN .ovpn
//	snake snakey <invite> [-name N] [-device D] [-bbr]   add a snakey tunnel from an invite
//	snake remove <tunnel>            remove a tunnel (id or name)
//	snake activity [-f] [-n N]       recent connections; -f keeps following
//	snake test [-app P] [-name N] [-dst A]   where a connection would go
//	snake lookup <name> [type] [-via W] [-server A]   ask DNS about a name
//	snake logs [-f]                  what the helper reported; -f keeps following
//	snake extension test <code.js> [<tests.js>]   run the tests of an extension
//	snake server …                   be a server for other devices (snake server help)
//	snake control …                  let paired devices manage this computer (snake control help)
//	snake computers …                computers this one manages (snake computers help)
//	snake config [file|-]            print the settings, or replace them from a file
//
// -json prints the helper's answer as JSON. -socket or SNAKE_SOCKET
// names another socket. -on NAME runs the command on a computer this one
// manages: all but start, stop, extension, control and computers.
//
// A browser starts it too, for Snake's extension (package browserlink).
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/irisariuan/snake-core/internal/browserlink"
	"github.com/irisariuan/snake-core/internal/buildversion"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/dnslookup"
)

var (
	socket  = flag.String("socket", envOr("SNAKE_SOCKET", defaultSocket), "the helper's socket")
	asJSON  = flag.Bool("json", false, "print the helper's answers as JSON")
	onName  = flag.String("on", "", "the computer to run the command on (see snake computers)")
	version = "dev"
)

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	if browserlink.Started(os.Args[1:]) {
		err := browserlink.Run(os.Stdin, os.Stdout, browserProgram(), func(ctx context.Context) (net.Conn, error) {
			return dialHelper(ctx, defaultSocket)
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "snake:", err)
			os.Exit(1)
		}
		return
	}
	flag.Usage = usage
	flag.Parse()
	args := flag.Args()
	if len(args) == 0 {
		args = []string{"status"}
	}
	if err := run(args[0], args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "snake:", clean(err.Error()))
		os.Exit(1)
	}
}

const mainUsage = `snake controls the Snake helper.

  snake status                       state, mode, tunnels and totals
  snake start | stop                 start or stop routing
  snake mode [isolated|connected]    how the Snake Client works: alone
                                     (isolated) or with your router (connected)
  snake policies                     list policies
  snake enable|disable <policy>      turn a policy on or off (id or name)
  snake tunnels                      list tunnels
  snake check <tunnel>               see now whether anything answers through it,
                                     how fast, and in which country it comes out
  snake import <file> [-name N] [-user U]
                                     add a WireGuard .conf or OpenVPN .ovpn
  snake snakey <invite> [-name N] [-device D] [-bbr]
                                     add a Snakey tunnel from a server's invite
  snake remove <tunnel>              remove a tunnel (id or name)
  snake activity [-f] [-n N]         recent connections; -f keeps following
  snake test [-app P] [-name N] [-dst A]
                                     where such a connection would go
  snake lookup <name> [type] [-via direct|TUNNEL] [-server ADDRESS]
                                     ask DNS about a name or an address, where
                                     the policies send it unless -via says so
  snake logs [-f]                    what the helper reported lately
  snake extension test <code.js> [<tests.js>]
                                     run the tests of an extension; without a name
                                     they are in code.test.js
  snake server ...                   be a server for other devices
                                     (snake server help lists its commands)
  snake pause [minutes] | resume     let everything go directly for a while
  snake control ...                  let paired devices manage this computer
                                     (snake control help lists its commands)
  snake computers ...                computers this one manages
                                     (snake computers help lists its commands)
  snake config [file|-]              print the settings, or replace them

Options before the command: -json, -socket PATH (or SNAKE_SOCKET), and
-on NAME, which runs the command on a computer this one manages (all but
start, stop, extension, control and computers).
`

func usage() { fmt.Fprint(os.Stderr, mainUsage) }

func run(cmd string, args []string) error {
	remote, remoteName = "", ""
	for _, a := range args {
		if k, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "="); k == "on" && strings.HasPrefix(a, "-") {
			return errors.New("write -on NAME before the command: snake -on NAME " + cmd)
		}
	}
	given := *onName != ""
	flag.Visit(func(f *flag.Flag) { given = given || f.Name == "on" })
	if given {
		if strings.TrimSpace(*onName) == "" {
			return errors.New("-on needs the computer's name")
		}
		if !slices.Contains(onOthers, cmd) {
			return fmt.Errorf("snake %s works on this computer only; -on is for %s", cmd, strings.Join(onOthers, ", "))
		}
		c, err := findComputer(*onName)
		if err != nil {
			return err
		}
		remote, remoteName = "/v1/remote/"+url.PathEscape(c.ID), c.Name
	}
	switch cmd {
	case "status":
		return status()
	case "start", "stop":
		var s statusReply
		if err := call("POST", "/v1/"+cmd, nil, &s); err != nil {
			return err
		}
		return show(s, func() { fmt.Println(stateLine(s)) })
	case "mode":
		return mode(args)
	case "policies":
		return policies()
	case "enable", "disable":
		return enable(args, cmd == "enable")
	case "tunnels":
		return tunnels()
	case "check":
		return check(args)
	case "import":
		return importFile(args)
	case "snakey":
		return addSnakey(args)
	case "remove":
		return remove(args)
	case "activity":
		return activity(args)
	case "test":
		return test(args)
	case "lookup":
		return lookup(args)
	case "logs":
		return logs(args)
	case "pause", "resume":
		return pause(cmd, args)
	case "extension":
		return extensionCmd(args)
	case "server":
		return serverCmd(args)
	case "control":
		return controlCmd(args)
	case "computers":
		return computersCmd(args)
	case "config":
		return configCmd(args)
	case "version", "-version", "--version":
		v := version
		if v == "dev" {
			if b := buildversion.Get(); b != "" {
				v = b
			}
		}
		fmt.Println("snake", v)
		return nil
	case "help", "-h", "--help":
		usage()
		return nil
	}
	return fmt.Errorf("unknown command %q (snake help lists them)", cmd)
}

// --- the helper's API

var client = &http.Client{
	Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialHelper(ctx, *socket)
	}},
}

func call(method, path string, in, out any) error {
	return callFor(20*time.Second, "", method, path, in, out)
}

// apiError is the helper's own answer that something is wrong.
type apiError struct {
	code int
	msg  string
}

func (e *apiError) Error() string { return e.msg }

// callFor is call with another limit on how long the helper may take,
// and the revision the change was made from ("": none).
func callFor(limit time.Duration, revision, method, path string, in, out any) error {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	return callCtx(ctx, revision, method, path, in, out)
}

func callCtx(ctx context.Context, revision, method, path string, in, out any) error {
	at := remote
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	if at != "" {
		path = at + strings.TrimPrefix(path, "/v1")
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://snake"+path, body)
	if err != nil {
		return err
	}
	if revision != "" {
		req.Header.Set("If-Match", `"`+revision+`"`)
	}
	resp, err := client.Do(req)
	if err != nil {
		// A unix socket fails inside a net.OpError; a Windows named pipe
		// gives the system's own error.
		if errors.Is(err, os.ErrNotExist) || strings.Contains(err.Error(), "no such file") {
			return fmt.Errorf("the helper is not running (no %s); %s", *socket, fromApp("start snaked", "install it from the Snake app's Helper page"))
		}
		if errors.Is(err, os.ErrPermission) || strings.Contains(err.Error(), "permission denied") {
			return fmt.Errorf("the helper's socket %s belongs to another user", *socket)
		}
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if at != "" && resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("%s does not let this computer do that: update Snake there", remoteName)
	}
	if resp.StatusCode/100 != 2 {
		var e struct{ Error string }
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			return &apiError{resp.StatusCode, e.Error}
		}
		if resp.StatusCode == http.StatusNotFound {
			return fmt.Errorf("this helper does not know %s %s: %s", method, path, fromApp("update snaked", "update it from the Snake app"))
		}
		return fmt.Errorf("%s %s: %s", method, path, resp.Status)
	}
	if raw, ok := out.(*json.RawMessage); ok {
		*raw = b // as it came: it may be changed and sent back
		return nil
	}
	if at != "" {
		if b, err = cleanJSON(b); err != nil {
			return err
		}
	}
	return json.Unmarshal(b, out)
}

// fromApp is app where the Snake app looks after the helper; Linux has
// no app.
func fromApp(linux, app string) string {
	if runtime.GOOS == "linux" {
		return linux
	}
	return app
}

// clean is s without what a terminal would act on instead of show: names
// and errors can come from other devices.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || shows(r) {
			return r
		}
		return '?'
	}, s)
}

// line is s clean and in one line, for a name in a table or a sentence.
func line(s string) string { return strings.ReplaceAll(clean(s), "\n", "?") }

// escaped is JSON with what a terminal would act on written as \u, so it
// is still the same JSON.
func escaped(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || shows(r):
			b.WriteRune(r)
		case r > 0xffff:
			r1, r2 := utf16.EncodeRune(r)
			fmt.Fprintf(&b, "\\u%04x\\u%04x", r1, r2)
		default:
			fmt.Fprintf(&b, "\\u%04x", r)
		}
	}
	return b.String()
}

// cleanJSON is another computer's answer with every text in it clean.
func cleanJSON(b []byte) ([]byte, error) {
	var v any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return json.Marshal(cleanValue(v))
}

// cleanValue is decoded JSON with every text and key in it clean.
func cleanValue(v any) any {
	switch v := v.(type) {
	case string:
		return clean(v)
	case []any:
		for i := range v {
			v[i] = cleanValue(v[i])
		}
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, x := range v {
			out[clean(k)] = cleanValue(x)
		}
		return out
	}
	return v
}

// shows: r is shown rather than acted on; every kind of space counts, as
// for the helper's names.
func shows(r rune) bool { return unicode.IsPrint(r) || unicode.Is(unicode.Zs, r) }

// show prints v as JSON with -json, otherwise runs text.
func show(v any, text func()) error {
	if *asJSON {
		return printJSON(v, "  ")
	}
	text()
	return nil
}

func printJSON(v any, indent string) error {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetIndent("", indent)
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := os.Stdout.WriteString(escaped(b.String()))
	return err
}

type tunnelState struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Type          string     `json:"type"`
	Running       bool       `json:"running"`
	Error         string     `json:"error,omitempty"`
	LastHandshake *time.Time `json:"last_handshake,omitempty"`
	Rx            uint64     `json:"rx"`
	Tx            uint64     `json:"tx"`
	Health        *struct {
		Down    bool   `json:"down,omitempty"`
		Country string `json:"country,omitempty"`
	} `json:"health,omitempty"`
}

type statusReply struct {
	Version   string `json:"version"`
	Mode      string `json:"mode"`
	Interface string `json:"interface"`
	Stopped   bool   `json:"stopped,omitempty"`
	Paused    *struct {
		Until *time.Time `json:"until,omitempty"`
	} `json:"paused,omitempty"`
	OpenVPN bool          `json:"openvpn"`
	Snakey  bool          `json:"snakey"`
	Tunnels []tunnelState `json:"tunnels"`
	Home    struct {
		State  string `json:"state"`
		Router string `json:"router,omitempty"`
		Name   string `json:"name,omitempty"`
		Group  string `json:"group,omitempty"`
	} `json:"home"`
	Stats struct {
		Direct, Tunnel, Blocked, Failed, DNS uint64
	} `json:"stats"`
	Unsupported []string `json:"unsupported,omitempty"`
}

func stateLine(s statusReply) string {
	if s.Stopped {
		return "routing stopped"
	}
	if p := s.Paused; p != nil && p.Until != nil {
		return "paused until " + p.Until.Local().Format("2006-01-02 15:04") + ", connections go out directly"
	} else if p != nil {
		return "paused until snake resume, connections go out directly"
	}
	return "routing through " + s.Interface
}

func status() error {
	var s statusReply
	if err := call("GET", "/v1/status", nil, &s); err != nil {
		return err
	}
	return show(s, func() {
		fmt.Printf("helper %s: %s\n", s.Version, stateLine(s))
		m := s.Mode
		if m == config.ModeConnected {
			switch s.Home.State {
			case "home":
				m += fmt.Sprintf(", at home (%s, group %s)", firstOf(s.Home.Name, s.Home.Router), firstOf(s.Home.Group, "none"))
			case "found":
				m += ", a Snake router is here but not saved"
			default:
				m += ", away from home"
			}
		}
		fmt.Println("mode:", line(m))
		if !s.OpenVPN {
			fmt.Println("this helper has no OpenVPN")
		}
		if len(s.Tunnels) > 0 {
			fmt.Println()
			printTunnelStates(s.Tunnels)
		}
		if !s.Stopped {
			fmt.Printf("\nconnections: %d direct, %d through tunnels, %d blocked, %d failed; %d name lookups\n",
				s.Stats.Direct, s.Stats.Tunnel, s.Stats.Blocked, s.Stats.Failed, s.Stats.DNS)
		}
		for _, u := range s.Unsupported {
			fmt.Println("not supported here:", line(u))
		}
	})
}

func firstOf(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func printTunnelStates(ts []tunnelState) {
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "TUNNEL\tID\tSTATE\tIN\tOUT")
	for _, t := range ts {
		state := "connected"
		switch {
		case t.Error != "":
			state = t.Error
		case !t.Running:
			state = "off"
		case t.LastHandshake == nil:
			state = "waiting for the server"
		case t.Health != nil && t.Health.Down:
			state = "nothing answers through it"
		case t.Health != nil && t.Health.Country != "":
			state = "connected, comes out in " + t.Health.Country
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", line(config.Tunnel{Name: t.Name, Type: t.Type}.Label()), line(t.ID), line(state), bytesText(t.Rx), bytesText(t.Tx))
	}
	w.Flush()
}

func bytesText(n uint64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

// --- settings

// settings are the helper's, with the revision they were read at.
type settings struct {
	*config.Config
	rev   string
	newer bool // they hold something this version does not know
}

func getConfig() (*settings, error) {
	// As it came: it is changed and sent back. What is shown of another
	// computer's is made clean then.
	var raw json.RawMessage
	if err := call("GET", "/v1/config", nil, &raw); err != nil {
		return nil, err
	}
	s := &settings{Config: config.Default()}
	if err := json.Unmarshal(raw, s.Config); err != nil {
		return nil, err
	}
	var r struct{ Revision string }
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	s.rev = r.Revision
	var err error
	s.newer, err = drops(raw, s.Config, "revision")
	return s, err
}

// drops: read, which was decoded from raw, does not hold everything set in
// it, so sending read back would remove that. beside: keys next to it.
func drops(raw []byte, read any, beside ...string) (bool, error) {
	var there, known map[string]any
	b, err := json.Marshal(read)
	if err == nil {
		err = errors.Join(json.Unmarshal(raw, &there), json.Unmarshal(b, &known))
	}
	for _, k := range beside {
		delete(there, k)
	}
	return lacks(known, there), err
}

// errNewer refuses to send back what drops found.
var errNewer = errors.New("the settings hold something this version of snake does not know and would remove; update Snake on this computer")

// lacks: something set in there (both decoded JSON) is missing in known.
func lacks(known, there any) bool {
	switch t := there.(type) {
	case map[string]any:
		k, _ := known.(map[string]any)
		for name, v := range t {
			// An off or an empty one counts: left out may mean on.
			if kv, ok := k[name]; !ok && v != nil && !empty(v) || ok && lacks(kv, v) {
				return true
			}
		}
	case []any:
		k, _ := known.([]any)
		for i, v := range t {
			if i >= len(k) || lacks(k[i], v) {
				return true
			}
		}
	}
	return false
}

// empty: a list or an object with nothing in it.
func empty(v any) bool {
	l, isList := v.([]any)
	m, isMap := v.(map[string]any)
	return isList && len(l) == 0 || isMap && len(m) == 0
}

// putConfig saves what getConfig read, changed; it is refused if the
// settings were changed by somebody else meanwhile.
func putConfig(s *settings) error {
	if s.newer {
		return errNewer
	}
	return sendConfig(s.Config, s.rev)
}

func sendConfig(cfg any, rev string) error {
	path := "/v1/config"
	if rev != "" {
		path += "?revision=" + url.QueryEscape(rev)
	}
	var s statusReply
	// The tunnels start again before it answers.
	return callFor(serverWait, "", "PUT", path, cfg, &s)
}

func mode(args []string) error {
	cfg, err := getConfig()
	if err != nil {
		return err
	}
	if len(args) == 0 {
		fmt.Println(line(cfg.Mode))
		return nil
	}
	if args[0] != config.ModeIsolated && args[0] != config.ModeConnected {
		return fmt.Errorf("the mode is %s or %s", config.ModeIsolated, config.ModeConnected)
	}
	cfg.Mode = args[0]
	if err := putConfig(cfg); err != nil {
		return err
	}
	fmt.Println("mode:", cfg.Mode)
	return nil
}

func policies() error {
	if remote != "" {
		return policySwitches()
	}
	cfg, err := getConfig()
	if err != nil {
		return err
	}
	return show(cfg.Policies, func() {
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tPOLICY\tON\tACTION\tTUNNELS\tKILL SWITCH\tRULES")
		for _, p := range cfg.Policies {
			action := firstOf(p.Action, config.ActionTunnel)
			rules := len(p.Apps) + len(p.Domains) + len(p.CIDRs) + len(p.ASNs) + len(p.Lists)
			var tuns []string
			for _, id := range p.Tunnels {
				if t, ok := cfg.Tunnel(id); ok {
					tuns = append(tuns, t.Label())
				} else {
					tuns = append(tuns, id)
				}
			}
			// What it lacks here refuses its traffic, as a kill switch does.
			as := cfg.Effective(p)
			for _, m := range as.Missing {
				if m.Kind != config.MissingChoice {
					tuns = append(tuns, m.Name+" (not on this device)")
				}
			}
			fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\t%d\n", p.ID, line(p.Name), yesNo(p.Enabled), action,
				line(firstOf(strings.Join(tuns, ", "), "-")), yesNo(config.On(as.KillSwitch)), rules)
		}
		w.Flush()
	})
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func enable(args []string, on bool) error {
	if len(args) != 1 {
		return errors.New("name one policy, by id or name")
	}
	if remote != "" {
		return switchPolicy(args[0], on)
	}
	cfg, err := getConfig()
	if err != nil {
		return err
	}
	i, err := findPolicy(cfg.Config, args[0])
	if err != nil {
		return err
	}
	// While a profile runs, the switch is the profile's.
	var s struct {
		Profile *struct {
			ID int `json:"id"`
		} `json:"profile"`
	}
	if err := call("GET", "/v1/status", nil, &s); err != nil {
		return err
	}
	where := ""
	if prof, ok := runningProfile(cfg.Config, s.Profile); ok {
		has := prof.Has(cfg.Policies[i].ID)
		switch {
		case on && !has:
			prof.Policies = append(prof.Policies, cfg.Policies[i].ID)
		case !on && has:
			prof.Policies = slices.DeleteFunc(prof.Policies, func(id int) bool { return id == cfg.Policies[i].ID })
		}
		where = " in profile " + line(prof.Name)
	} else {
		cfg.Policies[i].Enabled = on
	}
	if err := putConfig(cfg); err != nil {
		return err
	}
	fmt.Printf("%s: %s%s\n", line(cfg.Policies[i].Name), map[bool]string{true: "on", false: "off"}[on], where)
	return nil
}

// runningProfile is the profile the helper runs now, in cfg.
func runningProfile(cfg *config.Config, ps *struct {
	ID int `json:"id"`
}) (*config.Profile, bool) {
	if ps == nil {
		return nil, false
	}
	return cfg.Profile(ps.ID)
}

func findPolicy(cfg *config.Config, which string) (int, error) {
	id, numErr := strconv.Atoi(which)
	found := -1
	for i, p := range cfg.Policies {
		if (numErr == nil && p.ID == id) || strings.EqualFold(p.Name, which) {
			if found >= 0 {
				return 0, fmt.Errorf("%q names more than one policy: use its id", which)
			}
			found = i
		}
	}
	if found < 0 {
		return 0, fmt.Errorf("no policy %q (snake policies lists them)", which)
	}
	return found, nil
}

func findTunnel(cfg *config.Config, which string) (int, error) {
	for i, t := range cfg.Tunnels {
		if t.ID == which {
			return i, nil
		}
	}
	found := -1
	for i, t := range cfg.Tunnels {
		if strings.EqualFold(t.Name, which) {
			if found >= 0 {
				return 0, fmt.Errorf("%q names more than one tunnel: use its id", which)
			}
			found = i
		}
	}
	if found < 0 {
		return 0, fmt.Errorf("no tunnel %q (snake tunnels lists them)", which)
	}
	return found, nil
}

func tunnels() error {
	var s statusReply
	if err := call("GET", "/v1/status", nil, &s); err != nil {
		return err
	}
	return show(s.Tunnels, func() {
		if len(s.Tunnels) == 0 {
			fmt.Println("no tunnels yet (snake import <file>, snake snakey <invite>)")
			return
		}
		printTunnelStates(s.Tunnels)
	})
}

// check has the helper look at one tunnel now.
func check(args []string) error {
	if len(args) != 1 {
		return errors.New("name one tunnel, by id or name")
	}
	cfg, err := getConfig()
	if err != nil {
		return err
	}
	i, err := findTunnel(cfg.Config, args[0])
	if err != nil {
		return err
	}
	t := cfg.Tunnels[i]
	var h struct {
		Checked      time.Time `json:"checked"`
		OK           bool      `json:"ok"`
		Down         bool      `json:"down,omitempty"`
		Error        string    `json:"error,omitempty"`
		RTTMs        float64   `json:"rtt_ms,omitempty"`
		ExitIP       string    `json:"exit_ip,omitempty"`
		Country      string    `json:"country,omitempty"`
		CountryError string    `json:"country_error,omitempty"`
	}
	// Up to three servers are asked in turn, then the country.
	if err := callFor(40*time.Second, "", "POST", "/v1/tunnels/"+url.PathEscape(t.ID)+"/check", nil, &h); err != nil {
		return err
	}
	return show(h, func() {
		name := line(t.Label())
		if h.Error != "" {
			fmt.Printf("%s: nothing answers through it: %s\n", name, line(h.Error))
			return
		}
		fmt.Printf("%s: answers in %.0f ms\n", name, h.RTTMs)
		if h.CountryError != "" {
			fmt.Println("the country is not known:", line(h.CountryError))
		} else if h.Country != "" {
			fmt.Printf("comes out in %s as %s\n", line(h.Country), line(h.ExitIP))
		}
	})
}

var notID = regexp.MustCompile(`[^a-z0-9]+`)

// newID makes a tunnel id from its name, unique among the tunnels.
func newID(cfg *config.Config, name string) string {
	base := strings.Trim(notID.ReplaceAllString(strings.ToLower(name), "-"), "-")
	if base == "" {
		base = "tunnel"
	}
	id := base
	for n := 2; ; n++ {
		if _, err := findTunnelByID(cfg, id); err != nil && id != "direct" && id != "block" { // those are no tunnels (engine.Record.Via)
			return id
		}
		id = fmt.Sprintf("%s-%d", base, n)
	}
}

func findTunnelByID(cfg *config.Config, id string) (int, error) {
	for i, t := range cfg.Tunnels {
		if t.ID == id {
			return i, nil
		}
	}
	return 0, errors.New("none")
}

func addTunnel(t config.Tunnel) error {
	cfg, err := getConfig()
	if err != nil {
		return err
	}
	t.ID = newID(cfg.Config, t.Name)
	t.Enabled = true
	cfg.Tunnels = append(cfg.Tunnels, t)
	if err := putConfig(cfg); err != nil {
		return err
	}
	fmt.Printf("added tunnel %s, id %s; use it in a policy from the Snake app\n", line(t.Label()), t.ID)
	return nil
}

// flags parses options that may come before or after the positional
// arguments ("snake import home.conf -name Home").
func flags(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func importFile(args []string) error {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	name := fs.String("name", "", "the tunnel's name (default: the file's name)")
	user := fs.String("user", "", "OpenVPN user name; the password is asked for")
	pos, err := flags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("name one file: a WireGuard .conf or an OpenVPN .ovpn")
	}
	b, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	t := config.Tunnel{Name: *name, Conf: string(b)}
	if t.Name == "" {
		t.Name = strings.TrimSuffix(filepath.Base(pos[0]), filepath.Ext(pos[0]))
	}
	switch strings.ToLower(filepath.Ext(pos[0])) {
	case ".ovpn":
		t.Type = config.TypeOpenVPN
	case ".conf":
		t.Type = config.TypeWireGuard
		if strings.Contains(t.Conf, "\nremote ") || strings.HasPrefix(t.Conf, "client") {
			t.Type = config.TypeOpenVPN
		}
	default:
		return errors.New("the file must end in .conf (WireGuard) or .ovpn (OpenVPN)")
	}
	if *user != "" {
		if t.Type != config.TypeOpenVPN {
			return errors.New("-user is for OpenVPN tunnels")
		}
		t.Username = *user
		if t.Password, err = askPassword(); err != nil {
			return err
		}
	}
	return addTunnel(t)
}

func askPassword() (string, error) {
	if p := os.Getenv("SNAKE_PASSWORD"); p != "" {
		return p, nil
	}
	fmt.Fprint(os.Stderr, "password (shown as you type; or set SNAKE_PASSWORD): ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func addSnakey(args []string) error {
	fs := flag.NewFlagSet("snakey", flag.ContinueOnError)
	name := fs.String("name", "", "the tunnel's name (default: from the invite's server)")
	device := fs.String("device", "", "this device's name, as the server's owner sees it (default: the computer's name)")
	bbr := fs.Bool("bbr", false, "use BBR congestion control for uploads over QUIC")
	pos, err := flags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("give the invite the server's owner sent (it starts with snakey-invite:)")
	}
	if *device == "" {
		*device = remoteName // the key is made there
	}
	if *device == "" {
		*device, _ = os.Hostname()
		*device = strings.TrimSuffix(*device, ".local")
	}
	var imp struct {
		Conf, Pin string
		MambaKey  string `json:"mamba_key"`
	}
	if err := call("POST", "/v1/snakey/import", map[string]string{"invite": pos[0], "name": *device}, &imp); err != nil {
		return err
	}
	conf := imp.Conf
	if *bbr {
		var m map[string]any
		if err := json.Unmarshal([]byte(conf), &m); err == nil {
			if q, ok := m["quic"].(map[string]any); ok {
				q["congestion"] = "bbr"
				if b, err := json.Marshal(m); err == nil {
					conf = string(b)
				}
			}
		}
	}
	t := config.Tunnel{Name: *name, Type: config.TypeSnakey, Conf: conf}
	if t.Name == "" {
		t.Name = "snakey"
		var m struct{ QUIC, WS struct{ Addr, URL string } }
		if json.Unmarshal([]byte(conf), &m) == nil {
			if h, _, err := net.SplitHostPort(firstOf(m.QUIC.Addr)); err == nil {
				t.Name = h
			}
		}
	}
	if err := addTunnel(t); err != nil {
		return err
	}
	code := codeOf(config.ServerDevice{Name: *device, Pin: imp.Pin, MambaKey: imp.MambaKey})
	fmt.Println("this device's code, for the server's owner (it holds only public keys):")
	fmt.Println("  " + code)
	fmt.Println("the server lets this device in once its owner adds the code:")
	fmt.Println("  with the snakey program:       snakey device add   (paste the code when it asks)")
	fmt.Println("  on a computer with Snake:      snake server add <code>")
	fmt.Println("  on a Snake router:             its web page, under the Snakey server")
	return nil
}

func remove(args []string) error {
	if len(args) != 1 {
		return errors.New("name one tunnel, by id or name")
	}
	cfg, err := getConfig()
	if err != nil {
		return err
	}
	i, err := findTunnel(cfg.Config, args[0])
	if err != nil {
		return err
	}
	t := cfg.Tunnels[i]
	for _, p := range cfg.Policies {
		for _, id := range p.Tunnels {
			if id == t.ID {
				return fmt.Errorf("could not remove: the tunnel %s is still in use by the policy %q; take it out of the policy first", t.Label(), p.Name)
			}
		}
	}
	cfg.Tunnels = append(cfg.Tunnels[:i], cfg.Tunnels[i+1:]...)
	if err := putConfig(cfg); err != nil {
		return err
	}
	fmt.Println("removed", line(t.Label()))
	return nil
}

// --- activity

type record struct {
	Time    time.Time `json:"time"`
	Network string    `json:"network"`
	App     struct {
		PID  int    `json:"pid,omitempty"`
		Path string `json:"path,omitempty"`
		ID   string `json:"id,omitempty"`
	} `json:"app"`
	Dst     string `json:"dst"`
	Name    string `json:"name,omitempty"`
	Verdict struct {
		PolicyName string `json:"policy_name,omitempty"`
	} `json:"verdict"`
	Via   string `json:"via"`
	Error string `json:"error,omitempty"`
	// NoAnswer: it connected and asked, and nothing came back.
	NoAnswer bool `json:"no_answer,omitempty"`
}

func (r record) key() string {
	return fmt.Sprintf("%d %s %s %d", r.Time.UnixNano(), r.Network, r.Dst, r.App.PID)
}

func activity(args []string) error {
	fs := flag.NewFlagSet("activity", flag.ContinueOnError)
	follow := fs.Bool("f", false, "keep printing new connections")
	n := fs.Int("n", 30, "how many recent connections to print first")
	if _, err := flags(fs, args); err != nil {
		return err
	}
	if *n < 0 {
		return errors.New("-n takes 0 or more connections")
	}
	cfg, err := getConfig()
	if err != nil {
		return err
	}
	names := map[string]string{}
	for _, t := range cfg.Tunnels {
		names[t.ID] = t.Label()
	}
	seen := map[string]bool{}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	if !*asJSON {
		fmt.Fprintln(w, "TIME\tPID\tAPP\tDESTINATION\tWENT\tPOLICY")
	}
	first := true
	for {
		var rs []record
		if err := call("GET", "/v1/records", nil, &rs); err != nil {
			return err
		}
		var fresh []record
		for _, r := range rs {
			if k := r.key(); !seen[k] {
				seen[k] = true
				fresh = append(fresh, r)
			}
		}
		if first && len(fresh) > *n {
			fresh = fresh[len(fresh)-*n:]
		}
		first = false
		for _, r := range fresh {
			if *asJSON {
				printJSON(r, "")
				continue
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", r.Time.Local().Format("15:04:05"), pidText(r.App.PID),
				line(appName(r)), line(firstOf(r.Name, r.Dst)), line(went(r, names)), line(firstOf(r.Verdict.PolicyName, "-")))
		}
		w.Flush()
		if !*follow {
			return nil
		}
		if len(seen) > 20000 {
			seen = map[string]bool{}
			for _, r := range rs {
				seen[r.key()] = true
			}
		}
		time.Sleep(time.Second)
	}
}

func pidText(pid int) string {
	if pid == 0 {
		return "-"
	}
	return strconv.Itoa(pid)
}

func appName(r record) string {
	if r.App.Path == "" {
		return firstOf(r.App.ID, "unknown")
	}
	p := r.App.Path
	if i := strings.Index(p, ".app/"); i >= 0 {
		return strings.TrimSuffix(filepath.Base(p[:i+4]), ".app")
	}
	if remote != "" { // it may run Windows
		return p[strings.LastIndexAny(p, `/\`)+1:]
	}
	return filepath.Base(p)
}

func went(r record, names map[string]string) string {
	if r.Error != "" {
		return "failed: " + r.Error
	}
	silent := ""
	if r.NoAnswer {
		silent = "no answer, "
	}
	switch {
	case r.Via == "direct":
		return silent + "directly"
	case r.Via == "block":
		return "blocked"
	case strings.HasPrefix(r.Via, "router:"):
		return silent + "by the router's " + strings.TrimPrefix(r.Via, "router:")
	}
	return silent + "through " + firstOf(names[r.Via], r.Via)
}

// --- test and raw settings

func test(args []string) error {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	app := fs.String("app", "", "the program's path, e.g. /Applications/Safari.app")
	name := fs.String("name", "", "the site's name, e.g. example.org")
	dst := fs.String("dst", "", "the address, e.g. 93.184.215.14")
	pos, err := flags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 1 && *name == "" && *dst == "" {
		if net.ParseIP(pos[0]) != nil {
			*dst = pos[0]
		} else {
			*name = pos[0]
		}
	}
	var v struct {
		Action     string   `json:"action"`
		PolicyName string   `json:"policy_name,omitempty"`
		Tunnels    []string `json:"tunnels,omitempty"`
		KillSwitch bool     `json:"kill_switch,omitempty"`
		Rule       string   `json:"rule,omitempty"`
		Matched    bool     `json:"matched"`
	}
	if err := call("POST", "/v1/test", map[string]string{"app": *app, "name": *name, "dst": *dst}, &v); err != nil {
		return err
	}
	return show(v, func() {
		if !v.Matched {
			fmt.Println("no policy matches: it goes out directly")
			return
		}
		fmt.Printf("policy %s (rule %s): %s", line(v.PolicyName), line(firstOf(v.Rule, "-")), v.Action)
		if len(v.Tunnels) > 0 {
			fmt.Printf(" through %s", line(strings.Join(v.Tunnels, ", then ")))
		}
		if v.KillSwitch {
			fmt.Print(", kill switch on")
		}
		fmt.Println()
	})
}

func lookup(args []string) error {
	fs := flag.NewFlagSet("lookup", flag.ContinueOnError)
	via := fs.String("via", "", "direct, or a tunnel (id or name); default: where the policies send it")
	server := fs.String("server", "", "the DNS server's address; default: the network's, or the tunnel's own")
	pos, err := flags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 1 || len(pos) > 2 {
		return errors.New("snake lookup needs a name, and may have a type: snake lookup example.com MX")
	}
	cfg, err := getConfig()
	if err != nil {
		return err
	}
	if *via != "" && *via != "direct" {
		t, err := findTunnel(cfg.Config, *via)
		if err != nil {
			return err
		}
		*via = cfg.Tunnels[t].ID
	}
	typ := ""
	if len(pos) == 2 {
		typ = pos[1]
	}
	var r dnslookup.Result
	if err := callFor(30*time.Second, "", "POST", "/v1/lookup", map[string]string{"name": pos[0], "type": typ, "via": *via, "server": *server}, &r); err != nil {
		return err
	}
	return show(r, func() {
		way := "directly"
		switch t, ok := cfg.Tunnel(r.Via); {
		case r.Via == "block":
			way = "answered by Snake itself"
		case ok:
			way = "through " + t.Label()
		case r.Via != "direct":
			way = "not sent"
		}
		if r.Server != "" && way != "not sent" {
			way += ", asked " + r.Server
		}
		if r.PolicyName != "" {
			way += ", policy " + r.PolicyName
		}
		fmt.Printf("%s %s: %s (%s, %.0f ms)\n", line(r.Name), line(r.Type), line(firstOf(r.Error, r.Rcode)), line(way), r.TookMs)
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		for _, a := range r.Records {
			fmt.Fprintf(w, "%s\t%s\t%d\t%s\n", line(a.Name), line(a.Type), a.TTL, line(a.Data))
		}
		w.Flush()
		if r.Cut {
			fmt.Println("The answer has more than this.")
		}
	})
}

func logs(args []string) error {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	follow := fs.Bool("f", false, "keep printing new lines")
	if _, err := flags(fs, args); err != nil {
		return err
	}
	type logLine struct {
		Seq  int64     `json:"seq"`
		Time time.Time `json:"time"`
		Text string    `json:"text"`
	}
	var after int64
	for {
		var ls []logLine
		if err := call("GET", fmt.Sprintf("/v1/logs?after=%d", after), nil, &ls); err != nil {
			return err
		}
		for _, l := range ls {
			after = l.Seq
			if *asJSON {
				printJSON(l, "")
				continue
			}
			fmt.Println(l.Time.Local().Format("2006-01-02 15:04:05"), line(l.Text))
		}
		if !*follow {
			return nil
		}
		time.Sleep(time.Second)
	}
}

func configCmd(args []string) error {
	if len(args) == 0 {
		var raw json.RawMessage
		if err := call("GET", "/v1/config", nil, &raw); err != nil {
			return err
		}
		var out bytes.Buffer
		if json.Indent(&out, raw, "", "  ") != nil {
			out.Write(raw)
		}
		os.Stdout.WriteString(escaped(out.String()))
		return nil
	}
	var b []byte
	var err error
	if args[0] == "-" {
		b, err = io.ReadAll(os.Stdin)
	} else {
		b, err = os.ReadFile(args[0])
	}
	if err != nil {
		return err
	}
	// Checked here, and sent as it is: a newer Snake there may know more.
	given := config.Default()
	if err := json.Unmarshal(b, given); err != nil {
		return fmt.Errorf("the settings are not valid JSON: %v", err)
	}
	if err := given.OldSiteLines(); err != nil {
		return err
	}
	// The file replaces what is there, whatever it is.
	rev := ""
	if remote != "" { // which wants to be told what that was
		was, err := getConfig()
		if err != nil {
			return err
		}
		rev = was.rev
	}
	if err := sendConfig(json.RawMessage(b), rev); err != nil {
		return err
	}
	fmt.Println("saved and applied")
	return nil
}
