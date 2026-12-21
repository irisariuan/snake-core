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
//	  block what came in on lan (FWPM_CONDITION_SOURCE_INTERFACE_INDEX,
//	        "the source network interface for forwarded packets"), and
//	  block what comes from NET, whatever source address or interface,
//	        when the interface it would leave by is not the adapter
//	        (FWPM_CONDITION_IP_FORWARD_INTERFACE, "the network interface
//	        on which the packet being forwarded is to be sent out"): the
//	        helper gone (its routes go with the adapter), a tunnel
//	        endpoint's host route, another network of this computer's
//	  block to NET when the packet came from any interface but the
//	        adapter: other networks may not reach the devices through
//	        this computer
//	inbound packet layer (FWPM_LAYER_INBOUND_IPPACKET_V4):
//	  block to the adapter's own address arriving on any interface but
//	        the adapter (FWPM_CONDITION_INTERFACE_INDEX), loopback
//	        aside: a device must not inject into this computer's own
//	        connections, whose answers the capture sends to that address
//
// The adapter is named by its interface index where the layer offers no
// LUID: an index that a dead helper's adapter freed could go to another
// interface before the next start replaces the filters. The lan filter
// errs the safe way then (it blocks that interface's forwarding).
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
	fwRules    = []wf.RuleID{fwRuleOut, fwRuleLan, fwRuleIn, fwRuleSelf}
)

// forwarding is what Forward changed, to undo it.
type forwarding struct {
	Lan  string         `json:"lan"`
	Nets []netip.Prefix `json:"nets"`
	// LanLUID and CaptureLUID are the interfaces whose forwarding is
	// switched on. Old are the settings to put back (LUID -> enabled):
	// these two, and interfaces a record left over from before still
	// names (missing ones are kept until they come back).
	LanLUID     uint64          `json:"lan_luid"`
	CaptureLUID uint64          `json:"capture_luid"`
	Old         map[uint64]bool `json:"old"`
	// lanIndex and captureIndex are the interfaces' indexes, for the
	// filters.
	lanIndex, captureIndex uint32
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
	if fw := w.fw; fw != nil && fw.Lan == lan && slices.Equal(fw.Nets, v4) && fw.LanLUID == uint64(lanLUID) &&
		fw.lanIndex == uint32(ifc.Index) && fw.captureIndex == capRow.InterfaceIndex {
		// Put back filters deleted and settings changed behind our
		// back (an interface made again starts with forwarding off).
		if err := w.wfpLocked(func(s *wf.Session) error { return addFilters(s, fw, false) }); err != nil {
			return err
		}
		_, err := setForwarding(fw, true)
		return err
	}
	if err := w.unforwardLocked(); err != nil {
		return err
	}
	fw := &forwarding{Lan: lan, Nets: v4, LanLUID: uint64(lanLUID), CaptureLUID: uint64(w.luid), Old: map[uint64]bool{},
		lanIndex: uint32(ifc.Index), captureIndex: capRow.InterfaceIndex}
	for _, luid := range []winipcfg.LUID{lanLUID, w.luid} {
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
	if _, err := setForwarding(fw, true); err != nil {
		w.unforwardLocked()
		return err
	}
	return nil
}

// setForwarding switches forwarding on for fw's lan and adapter (on), or
// puts back the settings fw recorded. Putting back, it returns the
// interfaces that are missing now, with their settings.
func setForwarding(fw *forwarding, on bool) (map[uint64]bool, error) {
	var errs []error
	missing := map[uint64]bool{}
	set := fw.Old
	if on {
		set = map[uint64]bool{fw.LanLUID: true, fw.CaptureLUID: true}
	}
	for luid, want := range set {
		row, err := winipcfg.LUID(luid).IPInterface(windows.AF_INET)
		if err != nil {
			if !on && (errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND)) {
				missing[luid] = want
				continue
			}
			errs = append(errs, fmt.Errorf("interface %d: %w", luid, err))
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
	return missing, errors.Join(errs...)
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
// w.fwMu is held.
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
// (a filter cannot change, and Forward made those with these values):
// a check that takes no transaction, WFP's lock for the whole system.
// With replace, ones left behind with other values are deleted first,
// in one transaction with the new ones.
func addFilters(s *wf.Session, fw *forwarding, replace bool) error {
	if replace {
		tx, err := s.BeginTransaction()
		if err != nil {
			return err
		}
		defer tx.Abort()
		for _, id := range fwRules {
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

// filterRules are gateway mode's WFP filters (see the top of the file).
// Matches on different fields must all hold, on the same field one.
func filterRules(fw *forwarding) []*wf.Rule {
	var from, to []*wf.Match
	for _, n := range fw.Nets {
		from = append(from, &wf.Match{Field: wf.FieldIPSourceAddress, Op: wf.MatchTypeEqual, Value: n})
		to = append(to, &wf.Match{Field: wf.FieldIPDestinationAddress, Op: wf.MatchTypeEqual, Value: n})
	}
	notCapture := &wf.Match{Field: wf.FieldIPForwardInterface, Op: wf.MatchTypeNotEqual, Value: fw.CaptureLUID}
	rule := func(id wf.RuleID, name string, layer wf.LayerID, conds ...*wf.Match) *wf.Rule {
		return &wf.Rule{
			ID: id, Name: name, Layer: layer, Sublayer: fwSublayer, Provider: fwProvider,
			Weight: 10, Conditions: conds, Action: wf.ActionBlock, Persistent: true,
		}
	}
	return []*wf.Rule{
		rule(fwRuleOut, "Snake gateway: devices only into the adapter", wf.LayerIPForwardV4,
			append(from, notCapture)...),
		rule(fwRuleLan, "Snake gateway: their network only into the adapter", wf.LayerIPForwardV4,
			&wf.Match{Field: wf.FieldSourceInterfaceIndex, Op: wf.MatchTypeEqual, Value: fw.lanIndex}, notCapture),
		rule(fwRuleIn, "Snake gateway: to the devices only from the adapter", wf.LayerIPForwardV4,
			append(to, &wf.Match{Field: wf.FieldSourceInterfaceIndex, Op: wf.MatchTypeNotEqual, Value: fw.captureIndex})...),
		rule(fwRuleSelf, "Snake gateway: the adapter's address only through it", wf.LayerInboundIPPacketV4,
			&wf.Match{Field: wf.FieldIPLocalAddress, Op: wf.MatchTypeEqual, Value: Addr4.Addr()},
			&wf.Match{Field: wf.FieldInterfaceIndex, Op: wf.MatchTypeNotEqual, Value: fw.captureIndex},
			&wf.Match{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsNoneSet, Value: wf.ConditionFlagIsLoopback}),
	}
}

// unforwardLocked undoes Forward. w.fwMu is held. When that fails, it
// is still recorded, and tried again by the next stop or start.
func (w *win) unforwardLocked() error {
	if w.wfp != nil {
		w.wfp.Close()
		w.wfp = nil
	}
	if w.fw == nil {
		return nil
	}
	if err := cleanupForwarding(false); err != nil {
		return err
	}
	w.fw = nil
	return nil
}

// cleanupForwarding puts back the forwarding settings the registry
// recorded and deletes gateway mode's WFP objects, whoever made them
// (this helper, or one that died). The filters stay while a setting
// could not be put back (they drop what forwarding would let pass), and
// so does the record of what is left to do: an interface that is
// missing now (a USB adapter) is put back when it is there again at a
// later start. With force (the helper is uninstalled) everything goes
// all the same.
func cleanupForwarding(force bool) error {
	left, err := readState()
	if err != nil && !force {
		return err
	}
	var errs []error
	if left != nil {
		missing, err := setForwarding(left, false)
		if err != nil {
			errs = append(errs, err)
		}
		if len(missing) > 0 && !force {
			left.Old = missing
			if err := writeState(left); err != nil {
				errs = append(errs, err)
			}
			return errors.Join(errs...)
		}
		if len(missing) > 0 {
			errs = append(errs, fmt.Errorf("%d interface(s) missing: forwarding not put back there", len(missing)))
		}
	}
	if len(errs) > 0 && !force {
		return errors.Join(errs...)
	}
	s, err := openWFP()
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	defer s.Close()
	var wfpErrs []error
	for _, id := range fwRules {
		if err := s.DeleteRule(id); err != nil && !isErr(err, windows.FWP_E_FILTER_NOT_FOUND) {
			wfpErrs = append(wfpErrs, fmt.Errorf("delete a WFP filter: %w", err))
		}
	}
	if err := s.DeleteSublayer(fwSublayer); err != nil && !isErr(err, windows.FWP_E_SUBLAYER_NOT_FOUND) {
		wfpErrs = append(wfpErrs, fmt.Errorf("delete the WFP sublayer: %w", err))
	}
	if err := s.DeleteProvider(fwProvider); err != nil && !isErr(err, windows.FWP_E_PROVIDER_NOT_FOUND) {
		wfpErrs = append(wfpErrs, fmt.Errorf("delete the WFP provider: %w", err))
	}
	errs = append(errs, wfpErrs...)
	// The record goes last, once nothing is left to undo.
	if left != nil && (len(wfpErrs) == 0 || force) {
		if err := deleteState(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// CleanupGateway undoes what gateway mode left behind, for good: for
// the helper's uninstall (no helper will start again to finish it).
func CleanupGateway() error { return cleanupForwarding(true) }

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
