package daemon

import (
	"context"
	"crypto/rand"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/router"
	"github.com/irisariuan/snake-core/shared/config"
)

// Copies is what the router of this network lets the device copy.
type Copies struct {
	Router   string              `json:"router"` // the saved router's name
	Key      string              `json:"key"`
	Policies []router.CopyPolicy `json:"policies"`
	// Enter: instead of policies, the router asks for this many of the
	// pairing icons, which its web page shows (CopiesWith). Problem says
	// what was wrong with the ones just entered.
	Enter   int    `json:"enter,omitempty"`
	Problem string `json:"problem,omitempty"`
	// ID names policies got with icons. The router gives them once, so
	// they are kept a while for the copying that follows (Copied).
	ID string `json:"id,omitempty"`
}

// copiedFor is how long policies got with icons are kept for the person
// to choose from.
const copiedFor = 15 * time.Minute

// copied is the last policies got with icons, in memory only.
type copied struct {
	mu   sync.Mutex
	last Copies
}

func (c *copied) forget(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.last.ID == id {
		c.last = Copies{}
	}
}

var errCopiedGone = errors.New("the router's policies were read too long ago: copy them again")

// Copied returns the policies got with icons under id.
func (d *Daemon) Copied(id string) (Copies, error) {
	d.copied.mu.Lock()
	defer d.copied.mu.Unlock()
	if id == "" || id != d.copied.last.ID {
		return Copies{}, errCopiedGone
	}
	return d.copied.last, nil
}

// Copies asks the router of this network for its policies. It must be
// a saved router: its answer is signed with the saved key. A router that
// asks for icons first gives a router.NeedIcons error, with the router's
// name and key in Copies.
func (d *Daemon) Copies(ctx context.Context) (Copies, error) {
	return d.CopiesWith(ctx, nil)
}

// CopiesWith is Copies with the icons the person entered.
func (d *Daemon) CopiesWith(ctx context.Context, icons []int) (Copies, error) {
	cfg := d.Config()
	gw := d.sys.Gateway()
	if !gw.IsValid() {
		return Copies{}, errors.New("this network has no router")
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	var last error = errors.New("no snake router on this network")
	for _, port := range cfg.RouterPorts() {
		c := router.New(netip.AddrPortFrom(gw, uint16(port)), d.sys.DialDirect)
		var saved config.Router
		// The icons go only to the saved router, and it is asked who it
		// is before it gives its policies, which it does once.
		if len(icons) > 0 {
			h, err := c.Hello(ctx, 0)
			if err != nil {
				last = err
				continue
			}
			if saved, _ = cfg.SavedRouter(h.Key); saved.Key == "" {
				return Copies{}, errNotSaved
			}
		}
		pols, key, err := c.Policies(ctx, icons)
		var need *router.NeedIcons
		if errors.As(err, &need) {
			if saved.Key == "" {
				h, herr := c.Hello(ctx, 0)
				if herr != nil {
					return Copies{}, herr
				}
				if saved, _ = cfg.SavedRouter(h.Key); saved.Key == "" {
					return Copies{}, errNotSaved
				}
			}
			return Copies{Router: saved.Name, Key: saved.Key, Policies: []router.CopyPolicy{}, Enter: need.Count}, err
		}
		if err != nil {
			if len(icons) > 0 {
				return Copies{}, err // this was the router: no other port is one
			}
			last = err
			continue
		}
		saved, ok := cfg.SavedRouter(key)
		if !ok {
			return Copies{}, errNotSaved
		}
		if pols == nil {
			pols = []router.CopyPolicy{}
		}
		got := Copies{Router: saved.Name, Key: key, Policies: pols}
		if len(icons) > 0 {
			got.ID = rand.Text()
			d.copied.mu.Lock()
			d.copied.last = got
			d.copied.mu.Unlock()
			time.AfterFunc(copiedFor, func() { d.copied.forget(got.ID) })
		}
		return got, nil
	}
	return Copies{}, last
}

var errNotSaved = errors.New("the router of this network is not saved: save it first")

// CopyPolicies turns router policies into policies of this device,
// with ids after the configuration's. Tunnels are matched by name with
// the device's own tunnels; a copy whose tunnels the device has none of
// hands its connections to the router (via) when the router has a
// tunnel of the device, else it is saved off with no tunnels, to be
// finished by hand. On that router's own network a copy leaves the
// connections to the router. Copies go into a folder named after the
// router.
func CopyPolicies(cfg *config.Config, routerKey string, copies []router.CopyPolicy) []config.Policy {
	saved, _ := cfg.SavedRouter(routerKey)
	byName := map[string]string{}
	for _, t := range cfg.Tunnels {
		name := t.Name
		if name == "" {
			name = t.ID
		}
		byName[name] = t.ID
	}
	next := 1
	for _, p := range cfg.Policies {
		if p.ID >= next {
			next = p.ID + 1
		}
	}
	// Not in the folder of the policies that follow the router.
	folder := freeLabel(routerName(saved), func(n string) bool {
		return slices.ContainsFunc(cfg.Folders, func(x config.Folder) bool { return x.Name == n && x.From != nil })
	})
	out := []config.Policy{}
	for _, c := range copies {
		p := config.Policy{ID: next, Name: c.Name, Enabled: c.Enabled, Folder: folder,
			Domains: c.Domains, ASNs: c.ASNs, CIDRs: c.CIDRs, KillSwitch: config.Ptr(c.KillSwitch),
			AtRouters: map[string]config.Place{routerKey: {Action: config.PlaceRouterDecides}}}
		next++
		for _, name := range c.Tunnels {
			if id, ok := byName[name]; ok {
				p.Tunnels = append(p.Tunnels, id)
			}
		}
		if len(p.Tunnels) == 0 {
			if saved.Tunnel != "" {
				p.Action, p.Via = config.ActionVia, routerKey
			} else {
				p.Enabled = false
				p.Action = config.ActionDirect
			}
		}
		l := c.Leak
		if l.BlockDoT {
			p.Leak.BlockDoT = config.Ptr(true)
		}
		if l.BlockDoH {
			p.Leak.BlockDoH = config.Ptr(true)
		}
		if l.BlockQUIC {
			p.Leak.BlockQUIC = config.Ptr(true)
		}
		if l.WebRTC == "track" {
			p.Leak.WebRTC = config.Ptr(true)
		}
		if l.IPv6 == config.LeakIPv6Block {
			p.Leak.IPv6 = config.LeakIPv6Block
		}
		if _, err := netip.ParseAddr(l.DNSServer); err == nil {
			p.Leak.DNSServer = l.DNSServer
		}
		out = append(out, p)
	}
	return out
}
