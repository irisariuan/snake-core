package daemon

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/snakeypair"
)

// Managing this computer from other devices on the local network
// (control.Manager, with its API). Its settings are a file of their own
// (control.Path), not in the configuration, which controllers change.
// controlled lists what a controller may call.

// controlAPI is a source of the API that others may manage (a running
// Daemon).
type controlAPI interface {
	manager() *control.Manager
	Policies() []control.PolicySwitch
	SetPolicy(id int, on bool) error
}

func (d *Daemon) manager() *control.Manager { return d.ctl }

// controlled answers controllers. They may do what the apps here do, the
// tunnels' keys and the activity included (the person's choice), but
// not say who else may manage this computer, manage others through it,
// or start and stop the helper: that would shut them out. Nor may they
// change HTTPS interception (setsMITM), which gives away what is inside
// the connections. They may change the code of extensions, but not allow it to
// run: changed code waits for the person at the computer (extensions.go).
func controlled(h http.Handler) http.Handler {
	return control.Only(h,
		"GET /v1/status",
		"GET /v1/config",
		"PUT /v1/config",
		"GET /v1/records",
		"POST /v1/test",
		"POST /v1/lookup",
		"GET /v1/path",
		"GET /v1/dns/lists", "POST /v1/dns/lists",
		"GET /v1/logs",
		"GET /v1/mitm",
		"GET /v1/mitm/ca",
		"POST /v1/rules/check",
		"POST /v1/rules/format",
		"POST /v1/rules/blocks",
		"POST /v1/rules/newest",
		"POST /v1/colours",
		"POST /v1/rules/convert",
		"POST /v1/rules/upgrade",
		"POST /v1/mitm/needs",
		"POST /v1/lists/read",
		"POST /v1/lists/text",
		"POST /v1/home/check",
		"GET /v1/home/copies",
		"POST /v1/home/copies",
		"POST /v1/home/copies/icons",
		"GET /v1/follow",
		"POST /v1/follow",
		"POST /v1/follow/stop",
		"POST /v1/follow/tunnels",
		"POST /v1/follow/edit",
		"POST /v1/follow/own",
		"POST /v1/follow/back",
		"POST /v1/snakey/import",
		"GET /v1/snakey/pair/nearby",
		"POST /v1/snakey/pair/join",
		"POST /v1/snakey/pair/join/{id}/answer",
		"GET /v1/policies",
		"POST /v1/policies/{id}",
		"POST /v1/pause",
		"POST /v1/resume",
		"POST /v1/tunnels/{id}/restart",
		"POST /v1/tunnels/{id}/check",
		"GET /v1/server",
		"PUT /v1/server",
		"GET /v1/server/pair",
		"POST /v1/server/pair",
		"POST /v1/server/pair/{id}/answer",
		"POST /v1/server/pair/{id}/cancel",
		"POST /v1/server/openvpn/clients",
		"DELETE /v1/server/openvpn/clients/{name}",
		"POST /v1/server/wireguard/clients",
		"DELETE /v1/server/wireguard/clients/{name}",
	)
}

// newControl makes the Manager (off until its Start).
func (d *Daemon) newControl() {
	d.ctl = control.NewManager(control.ManagerOptions{
		Options: control.Options{Handler: controlled(d.Handler()), Allow: d.controlAllowed, Control: d.listenControl(), Logf: d.logf},
		Path:    control.Path(d.path),
		Name:    computerName,
		Waits:   &d.waits,
		Pair:    func() snakeypair.WaitOptions { return d.waitOptions(d.pairServer()) },
		Changed: d.servesAnew,
		Taken: func(port int) error {
			if c := d.sync.Config(); c.On && c.TCPPort() == port {
				return fmt.Errorf("port %d is where devices sync: choose another", port)
			}
			return nil
		},
	})
}

// servesAnew makes the firewall's rules follow who may connect.
func (d *Daemon) servesAnew() {
	d.srvMu.Lock()
	defer d.srvMu.Unlock()
	d.mu.Lock()
	srv := d.srvConf
	d.mu.Unlock()
	d.serving(srv)
}

// controlAllowed: controllers pair and connect from this computer's
// networks only (localOnly).
func (d *Daemon) controlAllowed(a netip.Addr) bool { return localOnly(d.pairServer())(a) }

// pairServer is the server's configuration, an empty one if none is set
// up: its networks and host matter to who may pair and where.
func (d *Daemon) pairServer() *config.Server {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.srvConf == nil {
		return &config.Server{}
	}
	return d.srvConf
}

// computerName is this computer's name without its domain.
func computerName() string {
	host, _ := os.Hostname()
	host, _, _ = strings.Cut(host, ".")
	if host == "" {
		return "computer"
	}
	return host
}

// Policies lists the policies' switches.
func (d *Daemon) Policies() []control.PolicySwitch {
	st := d.Status()
	cfg := d.Config()
	// The profile as SetPolicy finds it: cfg may not be applied yet.
	at := ""
	if st.Home.State == HomeAt {
		at = st.Home.Key
	}
	prof, _ := cfg.ProfileAt(at)
	text := map[int]string{}
	for _, w := range st.Policies {
		text[w.ID] = w.Text
	}
	out := make([]control.PolicySwitch, 0, len(cfg.Policies))
	for _, p := range cfg.Policies {
		on := p.Enabled
		if prof != nil {
			on = prof.Has(p.ID)
		}
		out = append(out, control.PolicySwitch{ID: p.ID, Name: p.Name, On: on, FolderOff: !cfg.FolderOn(p), Text: text[p.ID]})
	}
	return out
}

// SetPolicy switches a policy on or off: in the profile that runs, or
// by its own switch while none does.
func (d *Daemon) SetPolicy(id int, on bool) error {
	_, err := d.changeConfig(func() (*config.Config, error) {
		cfg, at, err := d.editable()
		if err != nil {
			return nil, err
		}
		i := slices.IndexFunc(cfg.Policies, func(p config.Policy) bool { return p.ID == id })
		if i < 0 {
			return nil, control.ErrNoPolicy
		}
		prof, _ := cfg.ProfileAt(at)
		if !turnPolicy(&cfg.Policies[i], prof, on) {
			return nil, nil
		}
		return cfg, nil
	})
	return err
}

// turnPolicy switches a policy on or off in a profile, or by its own switch (nil).
// false: it is so already.
func turnPolicy(p *config.Policy, prof *config.Profile, on bool) bool {
	switch {
	case prof == nil:
		was := p.Enabled
		p.Enabled = on
		return was != on
	case prof.Has(p.ID) == on:
		return false
	case on:
		prof.Policies = append(prof.Policies, p.ID)
	default:
		prof.Policies = slices.DeleteFunc(prof.Policies, func(x int) bool { return x == p.ID })
	}
	return true
}

// readJSON reads a small request; false: it has answered already.
func readJSON(w http.ResponseWriter, r *http.Request, to any) bool {
	return readUpTo(w, r, 1<<12, to)
}

// readUpTo is readJSON for bodies of up to most bytes.
func readUpTo(w http.ResponseWriter, r *http.Request, most int64, to any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, most)).Decode(to); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return false
	}
	return true
}
