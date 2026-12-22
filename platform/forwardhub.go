package platform

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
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
// out and the others' kept; when the others' fail too (one of theirs
// went away), nothing is forwarded until the next Set, so what the
// system does is known: nothing, never a set no one asked for. Every
// user calls again on its own (gateway mode each look), so the others
// come back once theirs work. After an error, who's set may still be
// kept for later (when the fault was another's): a user that does not
// want it applied later calls Set(who, nil).
func (h *ForwardHub) Set(who string, ins []ForwardIn) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(ins) == 0 {
		delete(h.sets, who)
	} else {
		h.sets[who] = slices.Clone(ins)
	}
	err := h.fw.Forward(h.allLocked())
	if err == nil {
		return nil
	}
	if len(ins) > 0 {
		delete(h.sets, who)
		rerr := h.fw.Forward(h.allLocked())
		if rerr == nil {
			return err
		}
		h.sets[who] = slices.Clone(ins) // not who's fault: kept for the next try
	}
	if nerr := h.fw.Forward(nil); nerr != nil {
		return errors.Join(err, nerr)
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

// RefusesReal is why this system cannot forward devices on lan when lan
// is the interface this computer reaches the Internet by, nil when it
// can.
func (p *ForwardPart) RefusesReal(lan string) error {
	if runtime.GOOS != "windows" {
		return nil
	}
	return errReal(lan)
}

// errReal is Windows' refusal (win.isReal).
func errReal(lan string) error {
	return fmt.Errorf("Windows cannot forward devices on %s, the network this computer reaches the Internet by: its own direct connections would stop. Put the devices on another network card, or use a Mac or a Linux computer", lan)
}

// RealInterface is the Forwarder's.
func (p *ForwardPart) RealInterface() (string, error) { return p.h.fw.RealInterface() }

// RealRouter is the Forwarder's. The system learns the router's hardware
// address only when it sends it something: unknown, it is asked for with
// a datagram to the discard port, and looked up once more.
func (p *ForwardPart) RealRouter() (netip.Addr, string, error) {
	gw, mac, err := p.h.fw.RealRouter()
	sys, ok := p.h.fw.(interface {
		DialDirect(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error)
	})
	if err != nil || mac != "" || !ok {
		return gw, mac, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c, err := sys.DialDirect(ctx, "udp", netip.AddrPortFrom(gw, 9))
	if err != nil {
		return gw, "", nil
	}
	defer c.Close()
	c.Write([]byte{0})
	time.Sleep(routerAnswer)
	return p.h.fw.RealRouter()
}

// routerAnswer is how long a router on a local network has to answer.
const routerAnswer = 200 * time.Millisecond
