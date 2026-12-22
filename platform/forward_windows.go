//go:build windows

package platform

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/irisariuan/snake-core/inbound"
	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// Gateway mode on Windows (Forwarder).
//
// Windows forwards per interface: an interface with forwarding enabled
// "can route packets to other interfaces" (netsh interface ipv4 set
// interface ... forwarding, Microsoft's netsh interface reference;
// MIB_IPINTERFACE_ROW.ForwardingEnabled). It is switched on for the
// devices' interface (their packets, into the adapter by the half
// routes) and for the adapter (the capture's answers, back to them by
// their network's route). No NAT is involved: the capture answers the
// devices itself. On the interface this computer reaches the Internet by
// (isReal), forwarding is kept off, and the helper reads the devices'
// packets itself instead (devread_windows.go).
//
// So that Windows fails closed, persistent Windows Filtering Platform
// filters, in a sublayer of our own, stay when the helper dies (WFP
// keeps persistent objects until they are deleted, also across a
// restart of the machine):
//
//	forward layer (FWPM_LAYER_IPFORWARD_V4, only packets that are
//	forwarded, not this computer's own):
//	per interface whose devices are forwarded (lan; filters of their own):
//	  block everything that came in on lan
//	        (FWPM_CONDITION_SOURCE_INTERFACE_INDEX, "the source network
//	        interface for forwarded packets"), but
//	  permit (a higher weight) what came in on lan from NET into the
//	        adapter (FWPM_CONDITION_IP_FORWARD_INTERFACE, "the network
//	        interface on which the packet being forwarded is to be sent
//	        out"), and
//	  block (higher still) what came in on lan from this computer's own
//	        addresses there: a device posing as this computer would get
//	        its policies instead of its own
//	  block what comes from NET on any interface when the interface it
//	        would leave by is not the adapter: the helper gone (its
//	        routes go with the adapter), a tunnel endpoint's host route,
//	        another network of this computer's
//	  block to NET when the packet came from any interface but the
//	        adapter: other networks may not reach the devices through
//	        this computer
//	inbound packet layer (FWPM_LAYER_INBOUND_IPPACKET_V4):
//	  block to the adapter's own address arriving on any interface but
//	        the adapter (FWPM_CONDITION_INTERFACE_INDEX), loopback
//	        aside: a device must not inject into this computer's own
//	        connections, whose answers the capture sends to that address
//
// Interfaces are named by their index where the layer offers no LUID
// for them: an index freed by a dead helper's adapter could go to
// another interface before the next start replaces the filters. The lan
// filters err the safe way then (they block that interface's
// forwarding); the adapter's would let that interface reach the devices
// and the adapter's address, if forwarding is on there, until the next
// start.
//
// Persistent filters are put in place once the Base Filtering Engine
// starts at boot (WFP's Basic Operation); before that, only boot-time
// filters apply, which this does not add. That matters only if a
// forwarding setting outlives a restart of the machine (the
// SetIpInterfaceEntry documentation does not say) after the helper died
// with gateway mode on, for the few seconds until the engine starts.
//
// What was changed is recorded in the registry first (HKLM, which only
// administrators can change), so the next start undoes what a helper
// that died left behind (cleanupForwarding).
const (
	fwRegKey   = `SOFTWARE\Snake\Gateway`
	fwRegValue = "State"
)

// The WFP objects' keys: fixed, so that cleanup finds them whoever made
// them.
var (
	fwProvider = wf.ProviderID{Data1: 0x536e616b, Data2: 0x6567, Data3: 0x7731, Data4: [8]byte{0x9a, 0x21, 0x73, 0x6e, 0x61, 0x6b, 0x65, 0x10}}
	fwSublayer = wf.SublayerID{Data1: 0x536e616b, Data2: 0x6567, Data3: 0x7732, Data4: [8]byte{0x9a, 0x21, 0x73, 0x6e, 0x61, 0x6b, 0x65, 0x11}}
	fwRuleOut  = wf.RuleID{Data1: 0x536e616b, Data2: 0x6567, Data3: 0x7733, Data4: [8]byte{0x9a, 0x21, 0x73, 0x6e, 0x61, 0x6b, 0x65, 0x12}}
	fwRuleIn   = wf.RuleID{Data1: 0x536e616b, Data2: 0x6567, Data3: 0x7734, Data4: [8]byte{0x9a, 0x21, 0x73, 0x6e, 0x61, 0x6b, 0x65, 0x13}}
	fwRuleSelf = wf.RuleID{Data1: 0x536e616b, Data2: 0x6567, Data3: 0x7735, Data4: [8]byte{0x9a, 0x21, 0x73, 0x6e, 0x61, 0x6b, 0x65, 0x14}}
	fwRuleLan  = wf.RuleID{Data1: 0x536e616b, Data2: 0x6567, Data3: 0x7736, Data4: [8]byte{0x9a, 0x21, 0x73, 0x6e, 0x61, 0x6b, 0x65, 0x15}}
	fwRuleDevs = wf.RuleID{Data1: 0x536e616b, Data2: 0x6567, Data3: 0x7737, Data4: [8]byte{0x9a, 0x21, 0x73, 0x6e, 0x61, 0x6b, 0x65, 0x16}}
	fwRuleOwn  = wf.RuleID{Data1: 0x536e616b, Data2: 0x6567, Data3: 0x7738, Data4: [8]byte{0x9a, 0x21, 0x73, 0x6e, 0x61, 0x6b, 0x65, 0x17}}
)

// fwState is held for any work on gateway mode's record and WFP objects,
// so that two instances in one process (the app stopped and started
// again) never interleave: after w.fwMu where both are held.
var fwState sync.Mutex

// fwMaxIns is how many interfaces' devices Forward takes: each has
// filters of its own, with keys made from fwRuleLan, fwRuleDevs and
// fwRuleOwn by their place (ruleFor).
const fwMaxIns = 8

// ruleFor is filter id's key for the i-th interface (0 is id itself).
func ruleFor(id wf.RuleID, i int) wf.RuleID {
	id.Data4[6] += byte(i)
	return id
}

// allRules are every filter key gateway mode may have made.
func allRules() []wf.RuleID {
	ids := []wf.RuleID{fwRuleOut, fwRuleIn, fwRuleSelf}
	for i := range fwMaxIns {
		ids = append(ids, ruleFor(fwRuleLan, i), ruleFor(fwRuleDevs, i), ruleFor(fwRuleOwn, i))
	}
	return ids
}

// forwarding is what Forward changed, to undo it.
type forwarding struct {
	Ins []winIn `json:"ins"`
	// CaptureLUID and each interface's LUID are the interfaces whose
	// forwarding is switched on. Old are the settings to put back
	// (LUID -> enabled): these, and interfaces a record left over from
	// before still names (missing ones are kept until they come back).
	CaptureLUID uint64          `json:"capture_luid"`
	Old         map[uint64]bool `json:"old"`
	// captureIndex is the adapter's index, for the filters.
	captureIndex uint32
	checked      time.Time // filters last re-added
}

// winIn is one interface's devices.
type winIn struct {
	Lan  string         `json:"lan"`
	Nets []netip.Prefix `json:"nets"`
	LUID uint64         `json:"luid"`
	// index is the interface's index, own this computer's addresses
	// there, for the filters.
	index uint32
	own   []netip.Addr
	// Read: Windows forwards nothing from there, the helper reads the
	// devices' packets (devread_windows.go). mtu is the interface's.
	Read bool `json:"read,omitempty"`
	mtu  int
}

// reads: the helper reads some interface's devices' packets.
func (fw *forwarding) reads() bool {
	return slices.ContainsFunc(fw.Ins, func(in winIn) bool { return in.Read })
}

func sameIn(a, b winIn) bool {
	return a.Lan == b.Lan && slices.Equal(a.Nets, b.Nets) && a.LUID == b.LUID && a.index == b.index && a.Read == b.Read && a.mtu == b.mtu && slices.Equal(a.own, b.own)
}

// isReal: luid is the interface the helper's own sockets are bound to.
func (w *win) isReal(luid winipcfg.LUID) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return luid == w.real.luid
}

// Forward makes each interface's devices on its networks (IPv4) reach
// the capture; none stops. Called again with the same arguments, it puts
// back what was changed behind its back.
func (w *win) Forward(ins []ForwardIn) error {
	w.fwMu.Lock()
	defer w.fwMu.Unlock()
	fwState.Lock()
	defer fwState.Unlock()
	if len(ins) == 0 {
		return w.unforwardLocked()
	}
	norm, err := normalForward(ins, w.name, func(n string) bool { return n != "" })
	if err != nil {
		return err
	}
	if len(norm) > fwMaxIns {
		return fmt.Errorf("at most %d interfaces can forward devices", fwMaxIns)
	}
	capRow, err := w.luid.Interface()
	if err != nil {
		return fmt.Errorf("the adapter: %w", err)
	}
	want := make([]winIn, 0, len(norm))
	for _, in := range norm {
		ifc, err := net.InterfaceByName(in.Lan)
		if err != nil {
			return fmt.Errorf("interface %s: %w", in.Lan, err)
		}
		if ifc.Flags&net.FlagLoopback != 0 {
			return fmt.Errorf("%s is the loopback interface", in.Lan)
		}
		luid, err := winipcfg.LUIDFromIndex(uint32(ifc.Index))
		if err != nil {
			return fmt.Errorf("interface %s: %w", in.Lan, err)
		}
		if luid == w.luid {
			return fmt.Errorf("%q cannot be the devices' interface", in.Lan)
		}
		x := winIn{Lan: in.Lan, Nets: in.Nets, LUID: uint64(luid), index: uint32(ifc.Index), mtu: ifc.MTU}
		x.Read = w.isReal(luid) || testReal != "" && in.Lan == testReal
		x.own = []netip.Addr{Addr4.Addr()}
		if addrs, err := ifc.Addrs(); err == nil {
			for _, a := range addrs {
				if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
					x.own = append(x.own, p.Addr())
				}
			}
			slices.SortFunc(x.own, netip.Addr.Compare)
			x.own = slices.Compact(x.own)
		} else if old := w.inLocked(in.Lan); old != nil && old.index == x.index {
			x.own = old.own // unreadable this time: as before
		} else {
			return fmt.Errorf("interface %s: %w", in.Lan, err)
		}
		want = append(want, x)
	}
	if fw := w.fw; fw != nil && slices.EqualFunc(fw.Ins, want, sameIn) && fw.captureIndex == capRow.InterfaceIndex {
		// Put back what was changed behind our back: the record, the
		// filters (each add, even of one already there, takes WFP's
		// lock for the whole system: not every look), the settings
		// (an interface made again starts with forwarding off).
		if left, err := readState(); err != nil || left == nil {
			if err := writeState(fw); err != nil {
				return err
			}
		}
		if time.Since(fw.checked) > 30*time.Second {
			if err := w.wfpLocked(func(s *wf.Session) error { return addFilters(s, fw, false) }); err != nil {
				return err
			}
			fw.checked = time.Now()
		}
		w.restoreGoneLocked(fw)
		if _, _, err := setForwarding(fw, true); err != nil {
			return err
		}
		return w.readLocked(fw)
	}
	if err := w.unforwardLocked(); err != nil {
		return err
	}
	fw := &forwarding{Ins: want, CaptureLUID: uint64(w.luid), Old: map[uint64]bool{}, captureIndex: capRow.InterfaceIndex}
	luids := []winipcfg.LUID{w.luid}
	for _, in := range want {
		luids = append(luids, winipcfg.LUID(in.LUID))
	}
	for _, luid := range luids {
		row, err := luid.IPInterface(windows.AF_INET)
		if err != nil {
			return fmt.Errorf("interface %d: %w", luid, err)
		}
		fw.Old[uint64(luid)] = row.ForwardingEnabled
	}
	// A record left behind (an interface that was missing at cleanup,
	// or a cleanup that failed) keeps what it says came before.
	if left, err := readState(); err != nil {
		return err
	} else if left != nil {
		for luid, v := range left.Old {
			fw.Old[luid] = v
		}
	}
	// Recorded before anything changes: a crash from here on is undone
	// at the next start.
	if err := writeState(fw); err != nil {
		return err
	}
	w.fw = fw
	// The filters before forwarding is switched on: a crash in between
	// leaves nothing forwarded past them. Ones left behind are
	// replaced in the same transaction.
	if err := w.wfpLocked(func(s *wf.Session) error { return addFilters(s, fw, true) }); err != nil {
		w.unforwardLocked()
		return err
	}
	fw.checked = time.Now()
	_, _, err = setForwarding(fw, true)
	if err == nil {
		err = w.readLocked(fw)
	}
	if err != nil {
		w.unforwardLocked()
	}
	return err
}

// restoreGoneLocked puts back the forwarding setting of interfaces the
// record keeps that forwarding no longer uses (missing when they left
// it: a VPN's adapter, a USB one), as soon as they are there again:
// their filters are gone, so forwarding left on there would pass the
// capture by. w.fwMu and fwState are held.
func (w *win) restoreGoneLocked(fw *forwarding) {
	used := map[uint64]bool{fw.CaptureLUID: true}
	for _, in := range fw.Ins {
		used[in.LUID] = true
	}
	gone := &forwarding{Old: map[uint64]bool{}}
	for luid, v := range fw.Old {
		if !used[luid] {
			gone.Old[luid] = v
		}
	}
	if len(gone.Old) == 0 {
		return
	}
	missing, failed, _ := setForwarding(gone, false)
	changed := false
	for luid := range gone.Old {
		if _, m := missing[luid]; m {
			continue
		}
		if _, f := failed[luid]; f {
			continue
		}
		delete(fw.Old, luid)
		changed = true
	}
	if changed {
		if err := writeState(fw); err != nil {
			log.Printf("gateway: %v", err)
		}
	}
}

// interfaceBack runs when an interface appears: interfaces the record
// keeps as missing get their settings back, and a cleanup that waited
// for them finishes.
func (w *win) interfaceBack() {
	w.fwMu.Lock()
	defer w.fwMu.Unlock()
	if w.fwClosed {
		return
	}
	fwState.Lock()
	defer fwState.Unlock()
	if w.fw != nil {
		w.restoreGoneLocked(w.fw)
		// An interface switched off and on: whether a socket bound
		// there still gets its packets is not documented. New ones
		// (where that fails yet, at the next look).
		if len(w.readers) > 0 {
			w.closeReadersLocked()
			if err := w.readLocked(w.fw); err != nil {
				log.Printf("gateway: %v", err)
			}
		}
		return
	}
	if left, err := readState(); err != nil || left == nil {
		return
	}
	if err := cleanupForwarding(nil, false); err != nil {
		log.Printf("gateway: left over from before, not undone yet: %v", err)
	}
}

// inLocked is the running forwarding's interface named lan (nil:
// none). w.fwMu is held.
func (w *win) inLocked(lan string) *winIn {
	if w.fw == nil {
		return nil
	}
	for i := range w.fw.Ins {
		if w.fw.Ins[i].Lan == lan {
			return &w.fw.Ins[i]
		}
	}
	return nil
}

// setForwarding switches forwarding on for fw's interfaces and adapter
// (on; off for the interfaces the helper reads), or puts back the
// settings fw recorded. Putting back, it returns the interfaces that
// are missing now and those it could not put back, with their settings.
func setForwarding(fw *forwarding, on bool) (missing, failed map[uint64]bool, err error) {
	var errs []error
	missing, failed = map[uint64]bool{}, map[uint64]bool{}
	set := fw.Old
	if on {
		set = map[uint64]bool{fw.CaptureLUID: true}
		for _, in := range fw.Ins {
			set[in.LUID] = !in.Read
		}
	}
	for luid, want := range set {
		row, err := winipcfg.LUID(luid).IPInterface(windows.AF_INET)
		if err != nil {
			if !on && (errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND)) {
				missing[luid] = want
				continue
			}
			errs = append(errs, fmt.Errorf("interface %d: %w", luid, err))
			failed[luid] = want
			continue
		}
		if row.ForwardingEnabled == want {
			continue
		}
		row.ForwardingEnabled = want
		// "For IPv4, the SitePrefixLength member must be set to 0"
		// (SetIpInterfaceEntry).
		row.SitePrefixLength = 0
		if err := row.Set(); err != nil {
			errs = append(errs, fmt.Errorf("forwarding on interface %d: %w", luid, err))
			failed[luid] = want
		}
	}
	return missing, failed, errors.Join(errs...)
}

func openWFP() (*wf.Session, error) {
	s, err := wf.New(&wf.Options{Name: "Snake gateway", Description: "Snake gateway mode"})
	if err != nil {
		return nil, fmt.Errorf("open the Windows Filtering Platform: %w", err)
	}
	return s, nil
}

// wfpLocked runs f with the WFP session kept open while gateway mode
// runs (opening one reads every layer's fields); one that failed is
// opened again next time, in case the filtering engine restarted.
// w.fwMu and fwState are held.
func (w *win) wfpLocked(f func(*wf.Session) error) error {
	if w.wfp == nil {
		s, err := openWFP()
		if err != nil {
			return err
		}
		w.wfp = s
	}
	err := f(w.wfp)
	if err != nil {
		w.wfp.Close()
		w.wfp = nil
	}
	return err
}

func isErr(err error, code windows.Handle) bool {
	return errors.Is(err, syscall.Errno(code))
}

// addFilters adds the WFP filters fw needs. Filters already there stay
// (a filter cannot change, and Forward made those with these values);
// each call is a transaction of its own all the same ("executed within
// an implicit transaction", WFP's Object Management). With replace,
// ones left behind with other values are deleted first, in one
// transaction with the new ones.
func addFilters(s *wf.Session, fw *forwarding, replace bool) error {
	if replace {
		tx, err := s.BeginTransaction()
		if err != nil {
			return err
		}
		defer tx.Abort()
		for _, id := range allRules() {
			if err := s.DeleteRule(id); err != nil && !isErr(err, windows.FWP_E_FILTER_NOT_FOUND) {
				return fmt.Errorf("delete a WFP filter: %w", err)
			}
		}
		if err := addObjects(s, fw); err != nil {
			return err
		}
		return tx.Commit()
	}
	return addObjects(s, fw)
}

func addObjects(s *wf.Session, fw *forwarding) error {
	err := s.AddProvider(&wf.Provider{ID: fwProvider, Name: "Snake", Description: "Snake gateway mode", Persistent: true})
	if err != nil && !isErr(err, windows.FWP_E_ALREADY_EXISTS) {
		return fmt.Errorf("add the WFP provider: %w", err)
	}
	err = s.AddSublayer(&wf.Sublayer{ID: fwSublayer, Name: "Snake gateway", Description: "Devices using this computer as their gateway", Persistent: true, Provider: fwProvider, Weight: 0xffff})
	if err != nil && !isErr(err, windows.FWP_E_ALREADY_EXISTS) {
		return fmt.Errorf("add the WFP sublayer: %w", err)
	}
	for _, r := range filterRules(fw) {
		if err := s.AddRule(r); err != nil && !isErr(err, windows.FWP_E_ALREADY_EXISTS) {
			return fmt.Errorf("add the WFP filter %q: %w", r.Name, err)
		}
	}
	return nil
}

// filterRules are gateway mode's WFP filters (see the top of the file):
// the forward and inbound ones once, the lan ones per interface. The
// capture never sends with a device's source (it answers a device as
// the host it reached, and reaches other devices as this computer), so
// fwRuleOut dropping such packets keeps nothing from working.
// Matches on different fields must all hold, on the same field one.
func filterRules(fw *forwarding) []*wf.Rule {
	var from, to []*wf.Match
	for _, in := range fw.Ins {
		for _, n := range in.Nets {
			from = append(from, &wf.Match{Field: wf.FieldIPSourceAddress, Op: wf.MatchTypeEqual, Value: n})
			to = append(to, &wf.Match{Field: wf.FieldIPDestinationAddress, Op: wf.MatchTypeEqual, Value: n})
		}
	}
	notCapture := &wf.Match{Field: wf.FieldIPForwardInterface, Op: wf.MatchTypeNotEqual, Value: fw.CaptureLUID}
	// In one sublayer the matching filter with the highest weight
	// decides (Filter Arbitration).
	ruleW := func(id wf.RuleID, name string, layer wf.LayerID, weight uint64, action wf.Action, conds ...*wf.Match) *wf.Rule {
		return &wf.Rule{
			ID: id, Name: name, Layer: layer, Sublayer: fwSublayer, Provider: fwProvider,
			Weight: weight, Conditions: conds, Action: action, Persistent: true,
		}
	}
	rule := func(id wf.RuleID, name string, layer wf.LayerID, conds ...*wf.Match) *wf.Rule {
		return ruleW(id, name, layer, 10, wf.ActionBlock, conds...)
	}
	rules := []*wf.Rule{
		rule(fwRuleOut, "Snake gateway: devices only into the adapter", wf.LayerIPForwardV4,
			append(append([]*wf.Match{}, from...), notCapture)...),
	}
	for i, in := range fw.Ins {
		var src, ownSrc []*wf.Match
		for _, n := range in.Nets {
			src = append(src, &wf.Match{Field: wf.FieldIPSourceAddress, Op: wf.MatchTypeEqual, Value: n})
		}
		for _, a := range in.own {
			ownSrc = append(ownSrc, &wf.Match{Field: wf.FieldIPSourceAddress, Op: wf.MatchTypeEqual, Value: a})
		}
		fromLan := &wf.Match{Field: wf.FieldSourceInterfaceIndex, Op: wf.MatchTypeEqual, Value: in.index}
		rules = append(rules,
			rule(ruleFor(fwRuleLan, i), "Snake gateway: nothing forwarded from their network", wf.LayerIPForwardV4, fromLan))
		if in.Read {
			// Not even into the adapter, should someone switch
			// forwarding on: the helper reads them already.
			continue
		}
		rules = append(rules,
			ruleW(ruleFor(fwRuleDevs, i), "Snake gateway: but the devices into the adapter", wf.LayerIPForwardV4, 20, wf.ActionPermit,
				append(append([]*wf.Match{}, src...), fromLan,
					&wf.Match{Field: wf.FieldIPForwardInterface, Op: wf.MatchTypeEqual, Value: fw.CaptureLUID})...),
			ruleW(ruleFor(fwRuleOwn, i), "Snake gateway: not as this computer", wf.LayerIPForwardV4, 30, wf.ActionBlock,
				append(ownSrc, fromLan)...),
		)
	}
	return append(rules,
		rule(fwRuleIn, "Snake gateway: to the devices only from the adapter", wf.LayerIPForwardV4,
			append(to, &wf.Match{Field: wf.FieldSourceInterfaceIndex, Op: wf.MatchTypeNotEqual, Value: fw.captureIndex})...),
		rule(fwRuleSelf, "Snake gateway: the adapter's address only through it", wf.LayerInboundIPPacketV4,
			&wf.Match{Field: wf.FieldIPLocalAddress, Op: wf.MatchTypeEqual, Value: Addr4.Addr()},
			&wf.Match{Field: wf.FieldInterfaceIndex, Op: wf.MatchTypeNotEqual, Value: fw.captureIndex},
			&wf.Match{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsNoneSet, Value: wf.ConditionFlagIsLoopback}),
	)
}

// unforwardLocked undoes Forward. w.fwMu and fwState are held. When that fails, it
// is still recorded, and tried again by the next stop or start.
func (w *win) unforwardLocked() error {
	w.unreadLocked()
	if w.wfp != nil {
		w.wfp.Close()
		w.wfp = nil
	}
	if w.fw == nil {
		return nil
	}
	if err := cleanupForwarding(w.fw, false); err != nil {
		return err
	}
	w.fw = nil
	return nil
}

// cleanupForwarding puts back the forwarding settings the registry
// recorded (or, with no record, mine's) and deletes gateway mode's WFP
// objects, whoever made them (this helper, or one that died). The
// filters stay while a setting could not be put back (they drop what
// forwarding would let pass), and so does the record of what is left to
// do: an interface that is missing now (a USB adapter) is put back when
// it is there again at a later start. With force (the helper is
// uninstalled) missing interfaces are given up on.
func cleanupForwarding(mine *forwarding, force bool) error {
	left, err := readState()
	if err != nil {
		if !force {
			return err
		}
		// Unreadable: keep the filters, which are safe without it.
		return fmt.Errorf("gateway mode's record, filters kept: %w", err)
	}
	if left == nil {
		left = mine
	}
	if left != nil {
		if left.reads() {
			if err := inbound.Set([]string{devFirewall}, nil); err != nil {
				log.Printf("gateway: %v", err)
			}
		}
		missing, failed, err := setForwarding(left, false)
		if force {
			missing = nil
		}
		if len(missing) > 0 || len(failed) > 0 {
			keep := map[uint64]bool{}
			for luid, v := range missing {
				keep[luid] = v
			}
			for luid, v := range failed {
				keep[luid] = v
			}
			left.Old = keep
			werr := writeState(left)
			if len(failed) == 0 && werr == nil {
				log.Printf("gateway: forwarding to put back on %d missing interface(s) at a later start; their filters stay", len(missing))
				return nil
			}
			return errors.Join(err, werr)
		}
	}
	s, err := openWFP()
	if err != nil {
		return err
	}
	defer s.Close()
	var errs []error
	for _, id := range allRules() {
		if err := s.DeleteRule(id); err != nil && !isErr(err, windows.FWP_E_FILTER_NOT_FOUND) {
			errs = append(errs, fmt.Errorf("delete a WFP filter: %w", err))
		}
	}
	if err := s.DeleteSublayer(fwSublayer); err != nil && !isErr(err, windows.FWP_E_SUBLAYER_NOT_FOUND) {
		errs = append(errs, fmt.Errorf("delete the WFP sublayer: %w", err))
	}
	if err := s.DeleteProvider(fwProvider); err != nil && !isErr(err, windows.FWP_E_PROVIDER_NOT_FOUND) {
		errs = append(errs, fmt.Errorf("delete the WFP provider: %w", err))
	}
	// The record goes last, once nothing is left to undo.
	if len(errs) == 0 {
		if err := deleteState(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// CleanupGateway undoes what gateway mode left behind, for good: for
// the helper's uninstall (no helper will start again to finish it).
func CleanupGateway() error {
	fwState.Lock()
	defer fwState.Unlock()
	return cleanupForwarding(nil, true)
}

// readState is the record of gateway mode's changes (nil: none).
func readState() (*forwarding, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, fwRegKey, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read gateway mode's record: %w", err)
	}
	defer k.Close()
	s, _, err := k.GetStringValue(fwRegValue)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read gateway mode's record: %w", err)
	}
	var fw forwarding
	if err := json.Unmarshal([]byte(s), &fw); err != nil {
		return nil, fmt.Errorf("gateway mode's record: %w", err)
	}
	return &fw, nil
}

func writeState(fw *forwarding) error {
	b, err := json.Marshal(fw)
	if err != nil {
		return err
	}
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, fwRegKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("record gateway mode: %w", err)
	}
	defer k.Close()
	return k.SetStringValue(fwRegValue, string(b))
}

func deleteState() error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, fwRegKey, registry.SET_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.DeleteValue(fwRegValue); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

// RealInterface is the default route's interface (its name, as Go's net
// package and the gateway setting know it).
func (w *win) RealInterface() (string, error) {
	w.mu.Lock()
	idx, offline := w.real.index, w.offline
	w.mu.Unlock()
	if offline || idx == 0 {
		return "", ErrNoNetwork
	}
	ifc, err := net.InterfaceByIndex(int(idx))
	if err != nil {
		return "", err
	}
	return ifc.Name, nil
}

// RealRouter is the real network's router and its hardware address, to
// tell one network from another.
func (w *win) RealRouter() (netip.Addr, string, error) {
	gw := w.Gateway()
	if !gw.IsValid() {
		return netip.Addr{}, "", ErrNoNetwork
	}
	out, err := run("arp", "-a", gw.String())
	if err != nil {
		return gw, "", nil
	}
	return gw, arpWindowsMAC(out, gw), nil
}
