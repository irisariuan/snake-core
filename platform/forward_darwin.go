//go:build darwin && !ios

package platform

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
)

// Gateway mode on macOS (Forwarder).
//
// macOS forwards between all interfaces or none (net.inet.ip.forwarding,
// xnu bsd/netinet/ip_input.c). With it on, the devices' packets follow
// the routing table like this computer's own: the half routes send them
// into the utun, and the capture's answers to them leave through the
// devices' interface by its network's route.
//
// So that macOS fails closed, a pf rule drops the devices' packets that
// would leave through their own interface instead of the utun: when
// the helper is gone (the half routes go with the utun) and for the few
// destinations routed past the utun (tunnel endpoints). It is loaded
// into an anchor under com.apple, which macOS's own /etc/pf.conf
// evaluates, and stays when the helper dies: pf's enable references are
// not tied to a process (xnu bsd/net/pf_ioctl.c generate_token, kept
// until DIOCSTOPREF). Sending ICMP redirects is switched off too: with
// the helper gone the kernel would tell the devices to use the router
// directly, and they could keep doing that after it came back
// (ip_input.c ipsendredirects).
//
// What was changed is written to stateFile first, so the next start
// undoes what a helper that died left behind (cleanupForwarding).
const (
	// Children of com.apple/* are evaluated in name order
	// (pf_step_into_anchor walks the anchor's red-black tree): 000
	// comes before Apple's own (numbered 100 and up), so a pass rule of
	// theirs cannot win first.
	pfAnchor = "com.apple/000.snake.gateway"
	sysFwd   = "net.inet.ip.forwarding"
	sysRedir = "net.inet.ip.redirect"
)

var stateFile = "/var/run/snake-gateway.json"

type forwarding struct {
	Ins    []fwIn            `json:"ins"`
	Others fwOthers          `json:"others"`
	Old    map[string]string `json:"old"` // sysctl name -> value before
	// Capture is the utun the devices' packets may leave through.
	Capture string `json:"capture"`
	// Ref is our pf enable reference (pfctl -E): its token and the pid
	// of the pfctl that took it, which pf keeps with it (a freed
	// token's value can come back as another program's).
	Ref *pfRef `json:"ref,omitempty"`
}

func sysctlGet(name string) (string, error) {
	out, err := run("sysctl", "-n", name)
	return strings.TrimSpace(out), err
}

func sysctlSet(name, v string) error {
	_, err := run("sysctl", "-w", name+"="+v)
	return err
}

// Forward makes each interface's devices on its networks (IPv4) reach
// the capture; none stops.
func (d *darwin) Forward(ins []ForwardIn) error {
	d.fwMu.Lock()
	defer d.fwMu.Unlock()
	if len(ins) == 0 {
		return d.unforwardLocked()
	}
	norm, err := normalForward(ins, d.name, validIfName)
	if err != nil {
		return err
	}
	want := make([]fwIn, 0, len(norm))
	for _, in := range norm {
		ifc, err := net.InterfaceByName(in.Lan)
		if err != nil {
			return fmt.Errorf("interface %s: %w", in.Lan, err)
		}
		if ifc.Flags&net.FlagLoopback != 0 {
			return fmt.Errorf("%s is the loopback interface", in.Lan)
		}
		var own []netip.Addr
		if addrs, err := ifc.Addrs(); err == nil {
			for _, a := range addrs {
				if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
					own = append(own, p.Addr())
				}
			}
		}
		slices.SortFunc(own, netip.Addr.Compare)
		// pf ties the devices to lan: this computer on the same network
		// through another interface (Ethernet and Wi-Fi at once) would
		// lose that network there.
		if other, err := alsoOn(in.Lan, in.Nets); err != nil {
			return err
		} else if other != "" {
			return fmt.Errorf("%s is on %s's network too: use one of them", other, in.Lan)
		}
		want = append(want, fwIn{Lan: in.Lan, Nets: in.Nets, Own: own})
	}
	others, err := otherNets(want, d.name)
	if err != nil {
		return err
	}
	if fw := d.fw; fw != nil && sameIns(fw.Ins, want) && fw.Capture == d.name {
		// Put back what changed behind our back: pf switched off
		// (pfctl -d drops every reference, pf_ioctl.c DIOCSTOP), our
		// reference gone, the rules flushed, or a main ruleset that no
		// longer evaluates them (pfOnLocked refuses that).
		if fw.Old[sysFwd] == "1" {
			others = fwOthers{}
		}
		moved := !fw.Others.equal(others)
		fw.Others = others
		if moved || !pfEnabled() || !refLive(fw.Ref) || !anchorLoaded() || !mainEvaluates() {
			if err := d.pfOnLocked(fw); err != nil {
				fw.Others = fwOthers{} // not loaded: again at the next look
				return err
			}
		}
		return d.settingsLocked()
	}
	if err := d.unforwardLocked(); err != nil {
		return err
	}
	fw := &forwarding{Ins: want, Others: others, Capture: d.name, Old: map[string]string{}}
	for _, name := range []string{sysFwd, sysRedir} {
		v, err := sysctlGet(name)
		if err != nil {
			return err
		}
		fw.Old[name] = v
	}
	if fw.Old[sysFwd] == "1" {
		// This Mac routed for others before gateway mode (its owner's
		// settings, or macOS for a shared connection): as it was.
		fw.Others = fwOthers{}
	}
	if err := writeState(fw); err != nil {
		return err
	}
	d.fw = fw
	if err := d.pfOnLocked(fw); err != nil {
		d.unforwardLocked()
		return err
	}
	// The rules before forwarding is switched on.
	if err := d.settingsLocked(); err != nil {
		d.unforwardLocked()
		return err
	}
	return nil
}

// alsoOn is another up interface of this computer on a network that
// overlaps nets ("": none).
func alsoOn(lan string, nets []netip.Prefix) (string, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, ifc := range ifs {
		if ifc.Name == lan || ifc.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			return "", fmt.Errorf("interface %s: %w", ifc.Name, err)
		}
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil || !p.Addr().Is4() {
				continue
			}
			for _, n := range nets {
				if n.Overlaps(p.Masked()) {
					return ifc.Name, nil
				}
			}
		}
	}
	return "", nil
}

// otherNets are the IPv4 networks of the interfaces that are neither
// the devices' nor the capture, without those macOS routes for itself
// (ownBridge).
func otherNets(ins []fwIn, capture string) (fwOthers, error) {
	var o fwOthers
	ifs, err := net.Interfaces()
	if err != nil {
		return o, err
	}
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			return o, fmt.Errorf("interface %s: %w", ifc.Name, err)
		}
		in := fwOther{If: ifc.Name}
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
				o.Self = append(o.Self, p.Addr())
				in.Nets = append(in.Nets, p.Masked())
			}
		}
		slices.SortFunc(in.Nets, func(a, b netip.Prefix) int {
			return cmp.Or(a.Addr().Compare(b.Addr()), a.Bits()-b.Bits())
		})
		in.Nets = slices.Compact(in.Nets)
		if ownBridge(ifc.Name) {
			o.VMs = append(o.VMs, in.Nets...)
			continue
		}
		// Only where there are neighbours: not a tunnel's or lo0's.
		if len(in.Nets) > 0 && ifc.Flags&net.FlagBroadcast != 0 && ifc.Name != capture && validIfName(ifc.Name) &&
			!slices.ContainsFunc(ins, func(in fwIn) bool { return in.Lan == ifc.Name }) {
			o.Ins = append(o.Ins, in)
		}
	}
	slices.SortFunc(o.Self, netip.Addr.Compare)
	o.Self = slices.Compact(o.Self)
	slices.SortFunc(o.VMs, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	slices.SortFunc(o.Ins, func(a, b fwOther) int { return strings.Compare(a.If, b.If) })
	return o, nil
}

func sameIns(a, b []fwIn) bool {
	return slices.EqualFunc(a, b, func(x, y fwIn) bool {
		return x.Lan == y.Lan && slices.Equal(x.Nets, y.Nets) && slices.Equal(x.Own, y.Own)
	})
}

// pfOnLocked switches pf on with a reference of our own (recorded
// before it is used) and loads the rules, once macOS's ruleset is seen
// to evaluate the anchor. d.fwMu is held.
func (d *darwin) pfOnLocked(fw *forwarding) error {
	// The rules work only where the main ruleset steps into com.apple's
	// anchors (macOS's /etc/pf.conf does; another firewall's may not).
	// Checked first: without it pf is not switched on at all.
	if !mainEvaluates() {
		return errors.New(`pf's ruleset does not evaluate anchor "com.apple/*" (was /etc/pf.conf replaced?): gateway mode cannot keep the devices to the policies`)
	}
	if !pfEnabled() || !refLive(fw.Ref) {
		// Gone (pfctl -d frees every reference): forgotten, never
		// released, so no other program's reference is dropped.
		fw.Ref = nil
		if err := writeState(fw); err != nil {
			return err
		}
		ref, err := pfEnable()
		if err != nil {
			return err
		}
		fw.Ref = ref
		if err := writeState(fw); err != nil {
			return err
		}
	}
	return loadAnchor(pfRules(fw.Ins, fw.Others, fw.Capture, Addr4.Addr()))
}

// pfEnable takes a pf enable reference (pfctl -E).
func pfEnable() (*pfRef, error) {
	cmd := exec.Command("pfctl", "-E")
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	pid := cmd.Process.Pid
	if err := cmd.Wait(); err != nil {
		return nil, fmt.Errorf("pfctl -E: %v: %s", err, strings.TrimSpace(out.String()))
	}
	tok := tokenOf(out.String())
	if tok == "" {
		return nil, fmt.Errorf("pfctl -E gave no token: %s", strings.TrimSpace(out.String()))
	}
	return &pfRef{Token: tok, PID: pid}, nil
}

var mainAnchorRe = regexp.MustCompile(`(?m)^anchor "com\.apple/\*"`)

// mainEvaluates: the main ruleset steps into com.apple's anchors (a
// filter anchor line, not scrub-anchor and the like).
func mainEvaluates() bool {
	out, err := run("pfctl", "-s", "rules")
	return err == nil && mainAnchorRe.MatchString(out)
}

// refLive: pf still holds ref, by token and pid. pfctl -s References
// lists the references (DIOCGETSTARTERS, which fails when there are
// none). An answer in a form not understood counts as held: taking a
// new reference every look would pile them up.
func refLive(ref *pfRef) bool {
	if ref == nil {
		return false
	}
	out, err := run("pfctl", "-s", "References")
	if err != nil {
		// None at all (ENOENT: no references) is gone; any other
		// failure says nothing, and a new reference each time would
		// leave the old one held for good.
		return !strings.Contains(out, "No such file") && pfEnabled()
	}
	refs, known := references(out)
	return !known || slices.Contains(refs, *ref)
}

func pfEnabled() bool {
	out, err := run("pfctl", "-s", "info")
	return err == nil && strings.Contains(out, "Status: Enabled")
}

func anchorLoaded() bool {
	out, err := run("pfctl", "-a", pfAnchor, "-s", "rules")
	return err == nil && strings.Contains(out, "block drop")
}

func loadAnchor(rules string) error {
	cmd := exec.Command("pfctl", "-a", pfAnchor, "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("pfctl -a %s -f -: %v: %s", pfAnchor, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// settingsLocked: forwarding on, redirects off. d.fwMu is held.
func (d *darwin) settingsLocked() error {
	for name, v := range map[string]string{sysRedir: "0", sysFwd: "1"} {
		if cur, err := sysctlGet(name); err == nil && cur == v {
			continue
		}
		if err := sysctlSet(name, v); err != nil {
			return err
		}
	}
	return nil
}

func (d *darwin) unforwardLocked() error {
	if d.fw == nil {
		return nil
	}
	d.fw = nil
	return cleanupForwarding()
}

// cleanupForwarding puts back what stateFile recorded, whoever recorded
// it: forwarding off first, then the pf rule and reference go.
func cleanupForwarding() error {
	b, err := os.ReadFile(stateFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var errs []error
	var fw forwarding
	if json.Unmarshal(b, &fw) == nil {
		for _, name := range []string{sysFwd, sysRedir} {
			if v, ok := fw.Old[name]; ok && (v == "0" || v == "1") {
				if err := sysctlSet(name, v); err != nil {
					errs = append(errs, err)
				}
			}
		}
	}
	run("pfctl", "-a", pfAnchor, "-F", "all")
	// Released only while pf still lists it as ours (token and pid).
	if fw.Ref != nil {
		out, _ := run("pfctl", "-s", "References")
		if refs, _ := references(out); slices.Contains(refs, *fw.Ref) {
			run("pfctl", "-X", fw.Ref.Token)
		}
	}
	if err := os.Remove(stateFile); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func writeState(fw *forwarding) error {
	b, err := json.Marshal(fw)
	if err != nil {
		return err
	}
	tmp := stateFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, stateFile)
}

func validIfName(n string) bool {
	return n != "" && len(n) < 16 && !strings.ContainsAny(n, "/ \t\n{}<>!,\"'") && n != "." && n != ".."
}

// RealInterface is the real network's interface.
func (d *darwin) RealInterface() (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.offline || d.realIf == "" {
		return "", ErrNoNetwork
	}
	return d.realIf, nil
}

// RealRouter is the real network's router and its hardware address
// (arp(8): "? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ...").
func (d *darwin) RealRouter() (netip.Addr, string, error) {
	gw := d.Gateway()
	if !gw.IsValid() {
		return netip.Addr{}, "", ErrNoNetwork
	}
	out, err := run("arp", "-n", gw.String())
	if err != nil {
		return gw, "", nil
	}
	return gw, arpMAC(out), nil
}
