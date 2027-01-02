package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/irisariuan/snake-core/engine"
	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/rules"
	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/dnslookup"
	"github.com/irisariuan/snake-core/shared/extension"
	"github.com/irisariuan/snake-core/shared/extension/ask"
	"github.com/irisariuan/snake-core/shared/extension/keep"
	mitm "github.com/irisariuan/snake-core/shared/intercept"
	"github.com/irisariuan/snake-core/shared/paint"
	"github.com/irisariuan/snake-core/shared/snakeypair"
	"github.com/irisariuan/snake-core/snakey"
)

// Handler serves the local API:
//
//	GET  /v1/status    tunnels, totals
//	GET  /v1/config    the configuration (holds tunnel keys)
//	PUT  /v1/config    validate, save and apply a configuration
//	POST /v1/home/check  look at the network again now (connected mode) -> status
//	POST /v1/snakey/import  {"invite":"snakey-invite:...","name":"this device"} -> {"conf","pin"}
//	GET  /v1/snakey/pair/nearby  servers waiting for a device on the LAN -> [{"name","addr"}]
//	POST /v1/snakey/pair/join  {"where":"address or snakey-pair:…","name":"this device","colors":true} -> {"id","enter":true}, or with an older server {"id","icons":[{"n","name"}]} to compare
//	POST /v1/snakey/pair/join/{id}/answer  {"entered":[5 of {"n","color"}]} the server shows, {"match":true} after comparing, or {} to stop -> {"conf","pin","mamba_key","listed"} or {"error"}
//	GET  /v1/records   the newest decided connections
//	POST /v1/rules/newest {"text", "tab", "apps", "exclude_apps", "lists", "all_traffic", "all_traffic_rules", "rules_here"} -> {"text", "notes", "lost"}
//	POST /v1/rules/blocks {"policy"} -> []config.Block, {} -> those of all policies (mitm.go)
//	POST /v1/rules/check {"text","mode","cursor"} -> parts, problems, suggestions (package rules)
//	POST /v1/colours {"text","type":"text/javascript"} -> {"format","parts"} (package shared/paint)
//	POST /v1/lists/read  {"text"} -> {"list","left_out","left_out_count","converted"} a rule list from a file's text
//	POST /v1/lists/text  a rule list -> {"text"} the same as a .rules file
//	POST /v1/test      {"app":"/path","id":"bundle.id","name":"host","dst":"1.2.3.4"} -> verdict
//	POST /v1/lookup    {"name":"host or address","type":"A","via":"","server":""} ask DNS; via "": where the policies send it, "direct" or a tunnel's id -> dnslookup.Result
//	GET  /v1/dns/lists  the built-in lists of config.DNSLists -> the same three lists
//	POST /v1/dns/lists  the lists as typed -> as the settings keep them, without
//	                    those that are the built-in ones; nothing is saved
//	GET  /v1/path?policy=ID, ?exit=ID or ?tunnel=ID  the routers and servers on the way, asked now -> Path (path.go)
//	     /v1/mitm…  HTTPS interception (mitm.go)
//	     /v1/extensions…  scripts that rules call (extensions.go)
//	GET  /v1/logs?after=SEQ  what the helper reported lately -> [{"seq","time","text"}]
//	POST /v1/tunnels/{id}/restart  close one tunnel and open it again -> status
//	GET  /v1/server    the snakey server for other devices (server.go)
//	PUT  /v1/server    save and apply its configuration -> the same
//	POST /v1/server/pair  {"name":"optional","colors":true} wait for a device to pair by icons; "colors": the app shows the coloured ones to enter on the device (one from before the colours sends "enter", and compares) -> pairing (serverpair.go)
//	GET  /v1/server/pair  the pairing in progress or last -> {"id","state","enter":[{"n","color","name"}],"older":{"from","icons"},"addresses","qr",…}
//	POST /v1/server/pair/{id}/answer  {"match":true} the icons of the older device -> pairing
//	POST /v1/server/pair/{id}/cancel  -> pairing
//	POST   /v1/server/openvpn/clients  {"name","host"} -> {"name","profile"} (openvpn.go)
//	DELETE /v1/server/openvpn/clients/{name}  -> the server view
//	POST   /v1/server/wireguard/clients  {"name","host"} -> {"name","profile"} (wireguard.go)
//	DELETE /v1/server/wireguard/clients/{name}  -> the server view
//	     /v1/follow…  routers whose policies this device follows (follow.go)
//	     /v1/computers…, /v1/remote/…  computers this device manages (computers.go)
//	POST /v1/browser  what Snake's browser extension asks (browser.go)
//	GET  /v1/browser/pages  what pages loaded, as it told (browserpages.go) -> BrowserPages
//	GET  /v1/browser/pages/{id}  one of them, with how its servers go -> BrowserPageView
//	DELETE /v1/browser/pages  forgets them -> BrowserPages
//	     /v1/control…, /v1/policies  devices that manage this computer (control.go)
//
// It has no login of its own: it listens on a unix socket (Windows: a
// named pipe) only its owner can open.
func (d *Daemon) Handler() http.Handler {
	return handler(d)
}

// serverAPI is a source of the API that runs the snakey server (a
// running Daemon).
type serverAPI interface {
	Server() ServerView
	SetServer(c *config.Server, sent SentParts, revision string) error
	control.Pairer
	OpenVPNAddClient(name, host string) (string, error)
	OpenVPNRemoveClient(name string) error
	WireGuardAddClient(name, host string) (string, error)
	WireGuardRemoveClient(name string) error
}

// api is what the local API is served from: a running Daemon, or the
// configuration file alone (Offline).
type api interface {
	Status() Status
	Config() *config.Config
	SetConfig(*config.Config) error
	CheckHome(context.Context) HomeStatus
	Copies(context.Context) (Copies, error)
	CopiesWith(ctx context.Context, icons []int) (Copies, error)
	Copied(id string) (Copies, error)
	Records() []engine.Record
	Test(app config.App, name string, dst netip.Addr) (decide.Verdict, error)
	Lookup(context.Context, Lookup) (dnslookup.Result, error)
	Path(ctx context.Context, policy int) (Path, error)
	ExitPath(ctx context.Context, id string) (Path, error)
	TunnelPath(ctx context.Context, id string) (Path, error)
	Logs() *Log
	// withExtensions calls f with the extensions, which are not kept.
	withExtensions(f func(*keep.Keeper))
	// connectionOf is f as an extension gets to know it.
	connectionOf(f decide.Flow) extension.Connection
	mitmProxy() *mitm.Proxy
	// pairServer is the servers' configuration, an empty one if none is set up.
	pairServer() *config.Server
	Pause(time.Duration)
	Resume()
	RestartTunnel(id string) error
	CheckTunnel(ctx context.Context, id string) (TunnelHealth, error)
	Following() (FollowInfo, error)
	Follow(ctx context.Context, router, name string) error
	StopFollowing(router string, remove bool) error
	SetFollowTunnels(router string, tunnels map[string]string) error
	MakeOwn(id int, keep bool) error
	BringBack(router string, id int) error
	EditFollowed(ctx context.Context, base, want config.Policy) error
}

// serverRevision is the revision that a PUT of the server's settings was made
// from ("": it does not say): If-Match, or ?revision= from apps that cannot
// set a header (mobile.Core.Call). One that cannot be read is an error, or
// the change would be made without the check it asked for.
func serverRevision(r *http.Request) (string, error) {
	if rev := strings.Trim(r.Header.Get("If-Match"), `"`); rev != "" {
		return rev, nil
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err == nil && !q.Has("revision") {
		return "", nil
	}
	rev := strings.Trim(q.Get("revision"), `"`)
	if err != nil || rev == "" || strings.ContainsFunc(rev, unicode.IsControl) {
		return "", errors.New("the revision in the address cannot be read")
	}
	return rev, nil
}

// configAt is a source of the API whose configuration has a revision, as others
// may change it too: a running Daemon (a computer that manages it), and an
// Offline once DeviceSync does something. Before that an Offline tells none:
// apps from before the sync know by it that nothing is routed.
type configAt interface {
	ConfigAt() (*config.Config, string)
	SetConfigAt(cfg *config.Config, revision string) (string, error)
}

// configMax is the longest configuration taken.
const configMax = control.MaxBody

// readConfig reads a configuration that is to be saved; false: it was
// too long, or did not arrive, and that is answered.
func readConfig(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, configMax))
	if e := (*http.MaxBytesError)(nil); errors.As(err, &e) {
		fail(w, http.StatusRequestEntityTooLarge, "the settings are too large to save: a rule list has too many rules")
	} else if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
	}
	return body, err == nil
}

func revised(d api) configAt {
	if o, ok := d.(*Offline); ok && !o.Devices.Paired() {
		return nil
	}
	ca, _ := d.(configAt)
	return ca
}

func handler(d api) http.Handler {
	mux := http.NewServeMux()
	followRoutes(mux, d)
	extensionRoutes(mux, d)
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, statusFor(r, d)) })
	// The configuration, with its "revision" where others may change it
	// too. A PUT with ?revision= is refused with 409 when that is no
	// longer the current one, or cannot be told; its answer has the
	// "revision" it made. (Not the status's config_revision: another
	// change can have come since.) Not a header: phones' calls have none.
	mux.HandleFunc("GET /v1/config", func(w http.ResponseWriter, r *http.Request) {
		ca := revised(d)
		if ca == nil {
			writeJSON(w, d.Config())
			return
		}
		cfg, rev := ca.ConfigAt()
		writeJSON(w, struct {
			*config.Config
			Revision string `json:"revision"`
		}{cfg, rev})
	})
	mux.HandleFunc("PUT /v1/config", func(w http.ResponseWriter, r *http.Request) {
		rev := r.URL.Query().Get("revision")
		if rev == "" && control.FromController(r) {
			// The person at the computer may be changing it too.
			fail(w, http.StatusPreconditionRequired, "say which revision of the settings the change was made from")
			return
		}
		body, ok := readConfig(w, r)
		if !ok {
			return
		}
		var err error
		cfg := config.Default()
		if err := json.Unmarshal(body, cfg); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		keepMITM(body, d.Config(), cfg, control.FromController(r))
		keepExtensions(body, d.Config(), cfg)
		cfg.KeepExits(d.Config())
		cfg.KeepOnlyHere(d.Config())
		if err := rules.CheckSize(cfg); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		if !control.FromController(r) {
			holdMITM(body, d.Config(), cfg)
		}
		// With ?synced=1 the app's sync puts together what was saved on several
		// devices: nobody is there to correct it.
		if r.URL.Query().Get("synced") == "" {
			if err := decide.RefuseSave(cfg, d.Config()); err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		made, ca := "", revised(d)
		if control.FromController(r) && setsMITM(d.Config(), cfg) {
			fail(w, http.StatusForbidden, onlyHere)
			return
		}
		if control.FromController(r) {
			was := d.Config()
			cfg.HoldRedirects(was, func(p config.Policy) config.Policy { return policyBefore(was, p) })
		}
		switch {
		case rev == "":
			err = d.SetConfig(cfg)
		case ca == nil:
			err = errConfigChanged
		default:
			made, err = ca.SetConfigAt(cfg, rev)
		}
		if err != nil {
			code := refusedCode(err)
			if errors.Is(err, errConfigChanged) {
				code = http.StatusConflict
			}
			fail(w, code, err.Error())
			return
		}
		writeJSON(w, struct {
			Status
			Revision string `json:"revision,omitempty"`
		}{statusFor(r, d), made})
	})
	mux.HandleFunc("POST /v1/home/check", func(w http.ResponseWriter, r *http.Request) {
		if a, ok := d.(interface{ askAgain() }); ok {
			a.askAgain()
		}
		d.CheckHome(r.Context())
		writeJSON(w, statusFor(r, d))
	})
	// The policies the router of this network lets the device copy
	// (GET), and those of them by name turned into policies of this
	// device (POST {"names": [...], "id"}; no names: all). Nothing is
	// saved: the app adds the policies through PUT /v1/config.
	//
	// Newer routers ask for icons first. An app that knows this asks
	// with ?icons=1 and gets {"enter": 4}, the number of pairing icons to
	// enter (without it the answer is an error whose words say to update
	// the app). POST /v1/home/copies/icons {"icons": [...]} then gives
	// the policies and their id, or "enter" again with a "problem"
	// when the router refused these icons.
	mux.HandleFunc("GET /v1/home/copies", func(w http.ResponseWriter, r *http.Request) {
		c, err := d.Copies(r.Context())
		var need *router.NeedIcons
		if err != nil && !(errors.As(err, &need) && r.URL.Query().Get("icons") == "1") {
			fail(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, c)
	})
	mux.HandleFunc("POST /v1/home/copies/icons", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Icons []int }
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<12)).Decode(&q); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		if len(q.Icons) == 0 {
			fail(w, http.StatusBadRequest, "no icons")
			return
		}
		c, err := d.CopiesWith(r.Context(), q.Icons)
		var need *router.NeedIcons
		if errors.As(err, &need) {
			c.Problem = need.Text
		} else if err != nil {
			fail(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, c)
	})
	mux.HandleFunc("POST /v1/home/copies", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Names []string
			ID    string
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&q); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		var c Copies
		var err error
		if q.ID != "" {
			c, err = d.Copied(q.ID)
		} else {
			c, err = d.Copies(r.Context())
		}
		if err != nil {
			fail(w, http.StatusBadGateway, err.Error())
			return
		}
		want := map[string]bool{}
		for _, n := range q.Names {
			want[n] = true
		}
		var pick []router.CopyPolicy
		for _, p := range c.Policies {
			if len(want) == 0 || want[p.Name] {
				pick = append(pick, p)
			}
		}
		writeJSON(w, map[string]any{"policies": CopyPolicies(d.Config(), c.Key, pick)})
	})
	// Checks rule text for the apps' rule editors (package rules), in version 1 or,
	// if it begins with "@rules 2", in version 2:
	// {"text", "mode": ""|"apps"|"sites", "cursor": UTF-16 offset or -1,
	// "apps": the Apps box's text, for the tags the Sites box uses}.
	// Answers the parts of every line to colour, what is wrong with a
	// line (the same checks as saving), and suggestions at the cursor
	// (rule words, and sites and programs seen lately).
	mux.HandleFunc("POST /v1/rules/check", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Text   string  `json:"text"`
			Mode   string  `json:"mode"`
			Cursor *int    `json:"cursor"`
			Apps   *string `json:"apps"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&q); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		o := rules.Options{Mode: q.Mode, Cursor: -1, Apps: q.Apps, Stat: runtime.GOOS != "ios" && runtime.GOOS != "android" && !control.FromController(r),
			Extensions: d.Config().ExtensionNames(), Names: ask.Names(d.Config().Extensions), Networks: []string{}, Policies: map[string]int{}, Lists: []string{}, NoApps: config.NoApps}
		conf := d.Config()
		for _, p := range conf.Policies {
			_, o.Policies[p.Name] = conf.PolicyNamed(p.Name)
		}
		for _, l := range conf.RuleLists {
			o.Lists = append(o.Lists, l.Name)
		}
		for _, x := range d.Config().Routers {
			o.Networks = append(o.Networks, x.Name)
		}
		if runtime.GOOS != "ios" && runtime.GOOS != "android" {
			conf := d.pairServer()
			o.Knows, o.Devices = conf.Knows, conf.DeviceNames()
			slices.Sort(o.Devices)
			o.Devices = slices.Compact(o.Devices)
		}
		if q.Cursor != nil {
			o.Cursor = *q.Cursor
			recs := d.Records()
			o.Recent = rules.FromRecords(len(recs), func(i int) (string, string, string) {
				return recs[i].Name, recs[i].App.Path, recs[i].App.ID
			})
		}
		writeJSON(w, rules.Check(q.Text, o))
	})
	// The colours of code in an editor: {"text", "type": its content type}.
	mux.HandleFunc("POST /v1/colours", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Text, Type string }
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, configMax)).Decode(&q); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, paint.Text(q.Type, q.Text))
	})
	// Rules in version 2: {"text"} -> the same rules in the usual form.
	mux.HandleFunc("POST /v1/rules/format", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Text string }
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, configMax)).Decode(&q); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, map[string]string{"text": rules.Format(q.Text)})
	})
	// Rules of version 1 in version 2, for the person to look at: {"apps": the
	// policy's apps, "text", "mode": "" or "intercept", "all_traffic", "lists": it
	// uses rule lists}. Nothing is saved.
	mux.HandleFunc("POST /v1/rules/convert", func(w http.ResponseWriter, r *http.Request) {
		var q rules.ToConvert
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, configMax)).Decode(&q); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		got, err := rules.Convert(q)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, got)
	})
	// Rules of version 2 in version 2.1, for the person to look at: {"text": those of a
	// policy, "tab": those of its MITM tab} as one text. Nothing is saved.
	mux.HandleFunc("POST /v1/rules/upgrade", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Text, Tab string }
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, configMax)).Decode(&q); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		got, err := rules.Upgrade(q.Text, q.Tab)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, got)
	})
	// A whole policy of an older version as one text in version 2.2, for the person to look
	// at (rules.ToUpgrade). Nothing is saved.
	mux.HandleFunc("POST /v1/rules/newest", func(w http.ResponseWriter, r *http.Request) {
		var q rules.ToUpgrade
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, configMax)).Decode(&q); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		got, err := rules.ToNewest(d.Config(), q)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, got)
	})
	// Reads the text of a rule list and writes one as text. Nothing is
	// saved: the app adds the list through PUT /v1/config. The app also
	// downloads a list from the web itself, so that the download follows
	// the policies as the app's other connections do.
	mux.HandleFunc("POST /v1/lists/read", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Text string }
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, configMax)).Decode(&q); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		got, err := rules.ReadList(q.Text)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, got)
	})
	mux.HandleFunc("POST /v1/lists/text", func(w http.ResponseWriter, r *http.Request) {
		var l config.RuleList
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, configMax)).Decode(&l); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, map[string]string{"text": rules.ListText(l)})
	})
	// Makes this device's snakey key and the tunnel's conf from a
	// server's invite. Nothing is saved here: the app adds a tunnel
	// with the conf through PUT /v1/config.
	mux.HandleFunc("POST /v1/snakey/import", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Invite, Name string }
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&q); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		c, err := snakey.Import(q.Invite, q.Name)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		out := map[string]string{"conf": c.Text(), "pin": c.Pin}
		if k := c.MambaPub(); k != "" {
			// The device's Mamba public key (Mamba and Cobra): the
			// server's owner adds it to the device's entry (mamba_key)
			// beside the pin.
			out["mamba_key"] = k
		}
		writeJSON(w, out)
	})
	// Pairing by icons: join a server that waits for a device.
	// Nothing is saved here either: the app adds the tunnel. The pairing
	// in progress lives in pairings, not in this handler: phones build a
	// handler per call (mobile.Core.Call), so join and answer meet there.
	mux.HandleFunc("GET /v1/snakey/pair/nearby", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, findNearby(r.Context(), 2*time.Second))
	})
	mux.HandleFunc("POST /v1/snakey/pair/join", func(w http.ResponseWriter, r *http.Request) {
		var dial func(context.Context, string) (net.Conn, error)
		if pd, ok := d.(pairDialer); ok {
			dial = pd.pairDial
		}
		joinPairing(w, r, &pairings, func(ctx context.Context, where string, o snakeypair.JoinOptions) (*snakeypair.Joining, error) {
			o.Dial = dial
			return snakeypair.Join(ctx, where, o)
		})
	})
	mux.HandleFunc("POST /v1/snakey/pair/join/{id}/answer", func(w http.ResponseWriter, r *http.Request) {
		var q snakeypair.Verdict
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<12)).Decode(&q); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		j := pairings.take(r.PathValue("id"))
		if j == nil {
			fail(w, http.StatusNotFound, "this pairing is over: start again")
			return
		}
		p, err := j.Answer(q)
		if err != nil {
			// Wrong icons, or a no on either side, is an outcome, not a failed call.
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
		out := map[string]string{"conf": p.Conf.Text(), "pin": p.Conf.Pin, "listed": p.Listed}
		if k := p.Conf.MambaPub(); k != "" {
			out["mamba_key"] = k
		}
		writeJSON(w, out)
	})
	// Pauses routing: {"minutes": N}, 0 or absent until resumed.
	mux.HandleFunc("POST /v1/pause", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Minutes int }
		if r.ContentLength != 0 {
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<12)).Decode(&q); err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		if q.Minutes < 0 || q.Minutes > 7*24*60 {
			fail(w, http.StatusBadRequest, "minutes must be between 0 (until resumed) and one week")
			return
		}
		d.Pause(time.Duration(q.Minutes) * time.Minute)
		writeJSON(w, statusFor(r, d))
	})
	mux.HandleFunc("POST /v1/resume", func(w http.ResponseWriter, r *http.Request) {
		d.Resume()
		writeJSON(w, statusFor(r, d))
	})
	// Restarts one tunnel. Answers at once with the status (the tunnel
	// "restarting"); the new session comes up in the background, and
	// the status calls after show how it went.
	mux.HandleFunc("POST /v1/tunnels/{id}/restart", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if _, ok := d.Config().Tunnel(id); !ok {
			fail(w, http.StatusNotFound, "no tunnel "+strconv.Quote(id))
			return
		}
		done := make(chan error, 1)
		go func() { done <- d.RestartTunnel(id) }()
		select {
		case err := <-done:
			if errors.Is(err, ErrNotUsed) || errors.Is(err, ErrSwitchedOff) || errors.Is(err, ErrClosed) {
				fail(w, http.StatusConflict, err.Error())
				return
			}
			if errors.Is(err, ErrMistake) {
				fail(w, http.StatusInternalServerError, err.Error())
				return
			}
		case <-time.After(300 * time.Millisecond):
		}
		writeJSON(w, statusFor(r, d))
	})
	// Checks one tunnel now: whether anything answers through it, how
	// fast, and where its connections come out. Answers its health.
	mux.HandleFunc("POST /v1/tunnels/{id}/check", func(w http.ResponseWriter, r *http.Request) {
		h, err := d.CheckTunnel(r.Context(), r.PathValue("id"))
		switch {
		case errors.Is(err, errNoTunnel):
			fail(w, http.StatusNotFound, err.Error())
		case err != nil:
			fail(w, http.StatusConflict, err.Error())
		default:
			writeJSON(w, h)
		}
	})
	if sv, ok := d.(serverAPI); ok {
		mux.HandleFunc("GET /v1/server", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, sv.Server()) })
		mux.HandleFunc("PUT /v1/server", func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
			if err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
			var c config.Server
			var has struct {
				OpenVPN   json.RawMessage `json:"openvpn"`
				WireGuard json.RawMessage `json:"wireguard"`
				Krait     json.RawMessage `json:"krait"`
			}
			if err := json.Unmarshal(body, &c); err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
			json.Unmarshal(body, &has)
			if control.FromController(r) {
				c.DropSecrets()
			}
			rev, err := serverRevision(r)
			if err != nil {
				fail(w, http.StatusBadRequest, err.Error())
				return
			}
			if err := sv.SetServer(&c, SentParts{OpenVPN: there(has.OpenVPN), WireGuard: there(has.WireGuard), Krait: there(has.Krait)}, rev); err != nil {
				code := http.StatusBadRequest
				if errors.Is(err, errServerChanged) {
					code = http.StatusConflict
				}
				fail(w, code, err.Error())
				return
			}
			writeJSON(w, sv.Server())
		})
		// Pairing a device with this server by icons.
		control.PairRoutes(mux, "/v1/server/pair", sv)
		addClient := func(add func(name, host string) (string, error)) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				var q struct{ Name, Host string }
				if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<12)).Decode(&q); err != nil {
					fail(w, http.StatusBadRequest, err.Error())
					return
				}
				profile, err := add(q.Name, q.Host)
				if err != nil {
					fail(w, http.StatusBadRequest, err.Error())
					return
				}
				writeJSON(w, map[string]string{"name": strings.TrimSpace(q.Name), "profile": profile})
			}
		}
		removeClient := func(remove func(name string) error) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				if err := remove(r.PathValue("name")); err != nil {
					code := http.StatusBadRequest
					if errors.Is(err, errNoClient) {
						code = http.StatusNotFound
					}
					fail(w, code, err.Error())
					return
				}
				writeJSON(w, sv.Server())
			}
		}
		mux.HandleFunc("POST /v1/server/openvpn/clients", addClient(sv.OpenVPNAddClient))
		mux.HandleFunc("DELETE /v1/server/openvpn/clients/{name}", removeClient(sv.OpenVPNRemoveClient))
		mux.HandleFunc("POST /v1/server/wireguard/clients", addClient(sv.WireGuardAddClient))
		mux.HandleFunc("DELETE /v1/server/wireguard/clients/{name}", removeClient(sv.WireGuardRemoveClient))
	}
	// The computers this device manages, whether or not it routes.
	if c, ok := d.(computersAPI); ok {
		computerRoutes(mux, c.computersPath(), c.computerDial())
	}
	if c, ok := d.(controlAPI); ok {
		if m := c.manager(); m != nil { // nil while newControl makes it: not for controllers
			m.Routes(mux)
		}
		control.PolicyRoutes(mux, c.Policies, c.SetPolicy)
	}
	if d, ok := d.(*Daemon); ok && d.sync != nil {
		d.sync.LocalRoutes(mux)
	}
	if d, ok := d.(*Daemon); ok {
		browserRoutes(mux, d)
	}
	mux.HandleFunc("GET /v1/records", func(w http.ResponseWriter, r *http.Request) {
		recs := d.Records()
		if d, ok := d.(*Daemon); ok && !control.FromController(r) {
			d.pages.name(recs) // for this computer's own app only
		}
		writeJSON(w, recs)
	})
	mux.HandleFunc("POST /v1/test", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ App, ID, Name, Dst string }
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&q); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		var dst netip.Addr
		if q.Dst != "" {
			var err error
			if dst, err = netip.ParseAddr(q.Dst); err != nil {
				fail(w, http.StatusBadRequest, q.Dst+" is not an IP address")
				return
			}
		}
		app := config.App{Path: q.App, ID: q.ID}
		v, err := decide.Verdict{}, error(nil)
		if t, ok := d.(*Daemon); ok && control.FromController(r) {
			// Whether an extension is allowed here is not for it to know, nor
			// does code of the person here run for what it types.
			v, err = t.testAsking(app, q.Name, dst, engine.AskNow{})
		} else {
			v, err = d.Test(app, q.Name, dst)
		}
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, v)
	})
	mux.HandleFunc("POST /v1/lookup", func(w http.ResponseWriter, r *http.Request) {
		var q Lookup
		if !readJSON(w, r, &q) {
			return
		}
		res, err := d.Lookup(r.Context(), q)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, res)
	})
	dnsListRoutes(mux)
	mux.HandleFunc("GET /v1/path", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		var p Path
		var err error
		if q.Has("tunnel") {
			p, err = d.TunnelPath(r.Context(), q.Get("tunnel"))
		} else if q.Has("exit") {
			p, err = d.ExitPath(r.Context(), q.Get("exit"))
		} else if id, bad := strconv.Atoi(q.Get("policy")); bad != nil {
			err = control.ErrNoPolicy
		} else {
			p, err = d.Path(r.Context(), id)
		}
		if err != nil {
			fail(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, p)
	})
	mux.HandleFunc("GET /v1/logs", d.Logs().serve)
	if m, ok := d.(mitmAPI); ok {
		mitmRoutes(mux, m)
		againRoutes(mux, m)
		tryRoutes(mux, m)
	}
	return mux
}

// joinPairing joins a side that waits for a device and keeps the pairing
// in store until it is answered.
func joinPairing(w http.ResponseWriter, r *http.Request, store *joinStore, join func(ctx context.Context, where string, o snakeypair.JoinOptions) (*snakeypair.Joining, error)) {
	var q struct {
		Where, Name string
		Colors      bool
	}
	if !readJSON(w, r, &q) {
		return
	}
	// The apps give up after 30 s; past that a late connection would
	// use up the other side's one chance with nobody left to answer.
	ctx, cancel := context.WithTimeout(r.Context(), pairJoinWait)
	defer cancel()
	j, err := join(ctx, q.Where, snakeypair.JoinOptions{Name: q.Name, Enter: q.Colors})
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if r.Context().Err() != nil {
		// The app left while connecting: free the other side at once.
		j.Cancel()
		fail(w, http.StatusBadRequest, "pairing cancelled")
		return
	}
	store.put(j)
	writeJSON(w, j)
	if r.Context().Err() != nil {
		// Gone before the reply arrived: nobody holds the id to
		// answer, so free it now rather than in pairForget.
		if t := store.take(j.ID); t != nil {
			t.Cancel()
		}
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false) // & as six bytes, in long lists
	enc.Encode(v)
}

// there: a PUT had this part.
func there(b json.RawMessage) bool { return len(b) > 0 && string(b) != "null" }

// dnsListRoutes are the calls about config.DNSLists. Nothing is saved: that
// goes with PUT /v1/config.
func dnsListRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/dns/lists", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, config.PresetDNSLists()) })
	mux.HandleFunc("POST /v1/dns/lists", func(w http.ResponseWriter, r *http.Request) {
		var l config.DNSLists
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, configMax)).Decode(&l); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := l.Tidy(); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, l)
	})
}

func fail(w http.ResponseWriter, code int, msg string) {
	failWith(w, code, map[string]any{"error": msg})
}

func failWith(w http.ResponseWriter, code int, v map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
