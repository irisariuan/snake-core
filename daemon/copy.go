package daemon

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/router"
)

// Copies is what the router of this network lets the device copy.
type Copies struct {
	Router   string              `json:"router"` // the saved router's name
	Key      string              `json:"key"`
	Policies []router.CopyPolicy `json:"policies"`
}

// Copies asks the router of this network for its policies. It must be
// a saved router: its answer is signed with the saved key.
func (d *Daemon) Copies(ctx context.Context) (Copies, error) {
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
		pols, key, err := c.Policies(ctx)
		if err != nil {
			last = err
			continue
		}
		saved, ok := cfg.SavedRouter(key)
		if !ok {
			return Copies{}, errors.New("the router of this network is not saved: save it first")
		}
		if pols == nil {
			pols = []router.CopyPolicy{}
		}
		return Copies{Router: saved.Name, Key: key, Policies: pols}, nil
	}
	return Copies{}, last
}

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
	folder := saved.Name
	if folder == "" {
		folder = "Router"
	}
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
