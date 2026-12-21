package platform

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
)

// ForwardHub shares a Forwarder among several users (gateway mode, a
// VPN server's tunnel interface): each sets its own interfaces, and the
// Forwarder gets them all.
type ForwardHub struct {
	fw   Forwarder
	mu   sync.Mutex
	sets map[string][]ForwardIn
}

// NewForwardHub shares fw.
func NewForwardHub(fw Forwarder) *ForwardHub {
	return &ForwardHub{fw: fw, sets: map[string][]ForwardIn{}}
}

// Set makes who's interfaces ins (none: who forwards nothing) and
// passes everyone's to the Forwarder. When that fails, who's are left
// out and the others' kept.
func (h *ForwardHub) Set(who string, ins []ForwardIn) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(ins) == 0 {
		delete(h.sets, who)
	} else {
		h.sets[who] = slices.Clone(ins)
	}
	err := h.fw.Forward(h.allLocked())
	if err != nil && len(ins) > 0 {
		delete(h.sets, who)
		h.fw.Forward(h.allLocked())
	}
	return err
}

func (h *ForwardHub) allLocked() []ForwardIn {
	whos := make([]string, 0, len(h.sets))
	for w := range h.sets {
		whos = append(whos, w)
	}
	slices.SortFunc(whos, strings.Compare)
	var all []ForwardIn
	for _, w := range whos {
		all = append(all, h.sets[w]...)
	}
	return all
}

// Part is who's share, with one interface at a time (gateway mode's
// way): Forward(lan, nets), "" for none.
func (h *ForwardHub) Part(who string) *ForwardPart { return &ForwardPart{h: h, who: who} }

// ForwardPart is one user's share of a ForwardHub.
type ForwardPart struct {
	h   *ForwardHub
	who string
}

// Forward forwards lan's devices on nets ("": none).
func (p *ForwardPart) Forward(lan string, nets []netip.Prefix) error {
	if lan == "" {
		return p.h.Set(p.who, nil)
	}
	return p.h.Set(p.who, []ForwardIn{{Lan: lan, Nets: nets}})
}

// RealInterface is the Forwarder's.
func (p *ForwardPart) RealInterface() (string, error) { return p.h.fw.RealInterface() }

// RealRouter is the Forwarder's.
func (p *ForwardPart) RealRouter() (netip.Addr, string, error) { return p.h.fw.RealRouter() }
