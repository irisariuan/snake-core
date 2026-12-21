//go:build windows

package platform

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"syscall"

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
// devices itself.
//
// So that Windows fails closed, persistent Windows Filtering Platform
// filters, in a sublayer of our own, stay when the helper dies (WFP
// keeps persistent objects until they are deleted, also across a
// restart of the machine):
//
//	forward layer (FWPM_LAYER_IPFORWARD_V4, only packets that are
//	forwarded, not this computer's own):
//	  block from NET when the interface it would leave by is not the
//	        adapter (FWPM_CONDITION_IP_FORWARD_INTERFACE, "the network
//	        interface on which the packet being forwarded is to be sent
//	        out"): the helper gone (its routes go with the adapter), a
//	        tunnel endpoint's host route, another network of this
//	        computer's
//	  block to NET when the packet came from any interface but the
//	        adapter (FWPM_CONDITION_SOURCE_INTERFACE_INDEX, "the source
//	        network interface for forwarded packets"): other networks
//	        may not reach the devices through this computer
//	inbound packet layer (FWPM_LAYER_INBOUND_IPPACKET_V4):
//	  block to the adapter's own address arriving on any interface but
//	        the adapter (FWPM_CONDITION_INTERFACE_INDEX), loopback
//	        aside: a device could inject into this computer's own
//	        connections, whose answers the capture sends to that address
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
	fwRules    = []wf.RuleID{fwRuleOut, fwRuleIn, fwRuleSelf}
)

// forwarding is what Forward changed, to undo it.
type forwarding struct {
	Lan  string         `json:"lan"`
	Nets []netip.Prefix `json:"nets"`
	// LanLUID and CaptureLUID are the interfaces whose forwarding was
	// switched on; Old their settings before (LUID -> enabled).
	LanLUID     uint64          `json:"lan_luid"`
	CaptureLUID uint64          `json:"capture_luid"`
	Old         map[uint64]bool `json:"old"`
	// captureIndex is the adapter's interface index, for the filters.
	captureIndex uint32
}

// Forward makes lan's devices on nets (IPv4) reach the capture; "" stops.
// Called again with the same arguments, it puts back what was changed
// behind its back.
func (w *win) Forward(lan string, nets []netip.Prefix) error {
	w.fwMu.Lock()
	defer w.fwMu.Unlock()
	if lan == "" {
		return w.unforwardLocked()
	}
	if lan == w.name {
		return fmt.Errorf("%q cannot be the devices' interface", lan)
	}
	var v4 []netip.Prefix
	for _, p := range nets {
		if p.Addr().Is4() {
			v4 = append(v4, p.Masked())
		}
	}
	slices.SortFunc(v4, netip.Prefix.Compare)
	v4 = slices.Compact(v4)
	if len(v4) == 0 {
		return fmt.Errorf("%s has no IPv4 network", lan)
	}
	ifc, err := net.InterfaceByName(lan)
	if err != nil {
		return fmt.Errorf("interface %s: %w", lan, err)
	}
	if ifc.Flags&net.FlagLoopback != 0 {
		return fmt.Errorf("%s is the loopback interface", lan)
	}
	lanLUID, err := winipcfg.LUIDFromIndex(uint32(ifc.Index))
	if err != nil {
		return fmt.Errorf("interface %s: %w", lan, err)
	}
	if lanLUID == w.luid {
		return fmt.Errorf("%q cannot be the devices' interface", lan)
	}
	capRow, err := w.luid.Interface()
	if err != nil {
		return fmt.Errorf("the adapter: %w", err)
	}
	if fw := w.fw; fw != nil && fw.Lan == lan && slices.Equal(fw.Nets, v4) && fw.LanLUID == uint64(lanLUID) {
		// Put back filters deleted and settings changed behind our
		// back (an interface made again starts with forwarding off).
		if err := addFilters(fw); err != nil {
			return err
		}
		return setForwarding(fw, true)
	}
	if err := w.unforwardLocked(); err != nil {
		return err
	}
	fw := &forwarding{Lan: lan, Nets: v4, LanLUID: uint64(lanLUID), CaptureLUID: uint64(w.luid), Old: map[uint64]bool{}, captureIndex: capRow.InterfaceIndex}
	for _, luid := range []winipcfg.LUID{lanLUID, w.luid} {
		row, err := luid.IPInterface(windows.AF_INET)
		if err != nil {
			return fmt.Errorf("interface %d: %w", luid, err)
		}
		fw.Old[uint64(luid)] = row.ForwardingEnabled
	}
	// Recorded before anything changes: a crash from here on is undone
	// at the next start.
	if err := writeState(fw); err != nil {
		return err
	}
	w.fw = fw
	// The filters before forwarding is switched on: a crash in between
	// leaves nothing forwarded past them.
	if err := addFilters(fw); err != nil {
		w.unforwardLocked()
		return err
	}
	if err := setForwarding(fw, true); err != nil {
		w.unforwardLocked()
		return err
	}
	return nil
}

// setForwarding switches forwarding on (or back to what it was) on the
// interfaces fw names.
func setForwarding(fw *forwarding, on bool) error {
	var errs []error
	for luid, old := range fw.Old {
		want := on || old
		row, err := winipcfg.LUID(luid).IPInterface(windows.AF_INET)
		if err != nil {
			if !on {
				continue // the interface is gone, and its setting with it
			}
			errs = append(errs, err)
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
		}
	}
	return errors.Join(errs...)
}

func openWFP() (*wf.Session, error) {
	s, err := wf.New(&wf.Options{Name: "Snake gateway", Description: "Snake gateway mode"})
	if err != nil {
		return nil, fmt.Errorf("open the Windows Filtering Platform: %w", err)
	}
	return s, nil
}

func isErr(err error, code windows.Handle) bool {
	return errors.Is(err, syscall.Errno(code))
}

// addFilters adds the WFP filters fw needs (filters already there stay:
// a filter cannot change, and Forward made those with these values).
func addFilters(fw *forwarding) error {
	s, err := openWFP()
	if err != nil {
		return err
	}
	defer s.Close()
	tx, err := s.BeginTransaction()
	if err != nil {
		return err
	}
	defer tx.Abort()
	err = s.AddProvider(&wf.Provider{ID: fwProvider, Name: "Snake", Description: "Snake gateway mode", Persistent: true})
	if err != nil && !isErr(err, windows.FWP_E_ALREADY_EXISTS) {
		return fmt.Errorf("add the WFP provider: %w", err)
	}
	err = s.AddSublayer(&wf.Sublayer{ID: fwSublayer, Name: "Snake gateway", Description: "Devices using this computer as their gateway", Persistent: true, Provider: fwProvider, Weight: 0xfff0})
	if err != nil && !isErr(err, windows.FWP_E_ALREADY_EXISTS) {
		return fmt.Errorf("add the WFP sublayer: %w", err)
	}
	for _, r := range filterRules(fw) {
		if err := s.AddRule(r); err != nil && !isErr(err, windows.FWP_E_ALREADY_EXISTS) {
			return fmt.Errorf("add the WFP filter %q: %w", r.Name, err)
		}
	}
	return tx.Commit()
}

// filterRules are gateway mode's WFP filters (see the top of the file).
// Matches on different fields must all hold, on the same field one.
func filterRules(fw *forwarding) []*wf.Rule {
	var from, to []*wf.Match
	for _, n := range fw.Nets {
		from = append(from, &wf.Match{Field: wf.FieldIPSourceAddress, Op: wf.MatchTypeEqual, Value: n})
		to = append(to, &wf.Match{Field: wf.FieldIPDestinationAddress, Op: wf.MatchTypeEqual, Value: n})
	}
	rule := func(id wf.RuleID, name string, layer wf.LayerID, conds ...*wf.Match) *wf.Rule {
		return &wf.Rule{
			ID: id, Name: name, Layer: layer, Sublayer: fwSublayer, Provider: fwProvider,
			Weight: 10, Conditions: conds, Action: wf.ActionBlock, Persistent: true,
		}
	}
	return []*wf.Rule{
		rule(fwRuleOut, "Snake gateway: devices only into the adapter", wf.LayerIPForwardV4,
			append(from, &wf.Match{Field: wf.FieldIPForwardInterface, Op: wf.MatchTypeNotEqual, Value: fw.CaptureLUID})...),
		rule(fwRuleIn, "Snake gateway: to the devices only from the adapter", wf.LayerIPForwardV4,
			append(to, &wf.Match{Field: wf.FieldSourceInterfaceIndex, Op: wf.MatchTypeNotEqual, Value: fw.captureIndex})...),
		rule(fwRuleSelf, "Snake gateway: the adapter's address only through it", wf.LayerInboundIPPacketV4,
			&wf.Match{Field: wf.FieldIPLocalAddress, Op: wf.MatchTypeEqual, Value: Addr4.Addr()},
			&wf.Match{Field: wf.FieldInterfaceIndex, Op: wf.MatchTypeNotEqual, Value: fw.captureIndex},
			&wf.Match{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsNoneSet, Value: wf.ConditionFlagIsLoopback}),
	}
}

// unforwardLocked undoes Forward. w.fwMu is held.
func (w *win) unforwardLocked() error {
	if w.fw == nil {
		return nil
	}
	w.fw = nil
	return cleanupForwarding()
}

// cleanupForwarding puts back the forwarding settings the registry
// recorded and deletes gateway mode's WFP objects, whoever made them
// (this helper, or one that died).
func cleanupForwarding() error {
	var errs []error
	// Forwarding off first: until the filters are gone they still
	// drop what would pass the capture by.
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, fwRegKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err == nil {
		defer k.Close()
		if s, _, err := k.GetStringValue(fwRegValue); err == nil {
			var fw forwarding
			if json.Unmarshal([]byte(s), &fw) == nil {
				if err := setForwarding(&fw, false); err != nil {
					errs = append(errs, err)
				}
			}
		}
	}
	s, err := openWFP()
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	defer s.Close()
	for _, id := range fwRules {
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
	if len(errs) == 0 && k != 0 {
		if err := k.DeleteValue(fwRegValue); err != nil && !errors.Is(err, registry.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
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
