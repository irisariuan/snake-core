package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/shared/snakeypair"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
	"github.com/irisariuan/snakey-protocol/snakey/pair/pairterm"
)

// The server for other devices, as the apps' Server pages show it: the
// snakey server, gateway mode, the OpenVPN and the WireGuard server.

const serverUsage = `snake server: let other devices use this computer as their server.

  snake server                       what runs, and the devices
  snake server on|off [snakey|gateway|openvpn|wireguard]
                                     switch a part on or off (default snakey)
  snake server set key=value ...     change the settings:
      host=NAME                      the name or address devices dial
      mamba=, cobra=                 on, off or a port
      krait=                         on or off: no port has to be open. Needs
      krait-meet=https://...         its meeting point (krait-stun= is optional)
      viper=, boa=                   on or off; port=N is the port of both
      routes=                        everything, or networks: 192.168.1.0/24,...
      address=10.98.0.1/24           the tunnel network
      mtu=N, passthrough=, bbr=      (mtu=0: automatic)
      interface=                     the gateway's interface (empty: automatic)
      openvpn-port=N, openvpn-tcp=, openvpn-network=
      wireguard-port=N, wireguard-network=
      awake=                         keep this computer awake while it serves
  snake server pair [-name N]        add a device: shows icons to enter on it
  snake server add <device code or pin> [-name N] [-mamba-key K]
                                     add a device by the code it shows
  snake server add <IP address> -name N
                                     name a device that uses the gateway
  snake server openvpn|wireguard add <name> [-host H] [-o FILE]
                                     add a device with any OpenVPN or WireGuard
                                     app, write its profile
  snake server remove <name>         remove a device or client
  snake server invite                the invite for devices added by code
`

// serverWait is how long a change may take: the helper stops and starts
// the servers (openvpn among them) before it answers.
const serverWait = 90 * time.Second

func serverCmd(args []string) error {
	if len(args) == 0 {
		return showServer()
	}
	rest := args[1:]
	switch args[0] {
	case "status":
		return showServer()
	case "on", "off":
		return switchServer(rest, args[0] == "on")
	case "set":
		return setServer(rest)
	case "pair":
		return pairDevice(rest)
	case "add":
		return addDevice(rest)
	case "openvpn", "wireguard":
		if len(rest) > 0 && rest[0] == "add" {
			return addVPN(args[0], rest[1:])
		}
		return fmt.Errorf("write: snake server %s add <name>", args[0])
	case "remove":
		return removeDevice(rest)
	case "invite":
		return invite()
	case "help", "-h", "--help":
		fmt.Fprint(os.Stderr, serverUsage)
		return nil
	}
	return fmt.Errorf("unknown command \"server %s\" (snake server help lists them)", args[0])
}

// serverView is what GET /v1/server answers.
type serverView struct {
	Config   *config.Server `json:"config"`
	Revision string         `json:"revision"`
	Status   struct {
		Running     bool   `json:"running"`
		Error       string `json:"error"`
		Invite      string `json:"invite"`
		InviteError string `json:"invite_error"`
		KraitRoom   string `json:"krait_room"`
		KraitOnline bool   `json:"krait_online"`
		Sessions    []struct {
			Device    string `json:"device"`
			Transport string `json:"transport"`
			From      string `json:"from"`
		} `json:"sessions"`
	} `json:"status"`
	Gateway struct {
		Running   bool   `json:"running"`
		Error     string `json:"error"`
		Interface string `json:"interface"`
		Address   string `json:"address"`
		DNS       string `json:"dns"`
	} `json:"gateway"`
	OpenVPN struct {
		Running   bool   `json:"running"`
		Error     string `json:"error"`
		Connected []struct {
			Name string `json:"name"`
			From string `json:"from"`
		} `json:"connected"`
	} `json:"openvpn"`
	WireGuard struct {
		Running   bool   `json:"running"`
		Error     string `json:"error"`
		Connected []struct {
			Name string `json:"name"`
			From string `json:"from"`
		} `json:"connected"`
	} `json:"wireguard"`
	Serving struct {
		Awake         bool   `json:"awake"`
		AwakeError    string `json:"awake_error"`
		FirewallError string `json:"firewall_error"`
	} `json:"serving"`
	FileError string `json:"file_error"`

	raw json.RawMessage
}

func serverCall(revision, method, path string, in any) (*serverView, error) {
	var raw json.RawMessage
	if err := callFor(serverWait, revision, method, path, in, &raw); err != nil {
		return nil, err
	}
	v := &serverView{raw: raw}
	if err := json.Unmarshal(raw, v); err != nil {
		return nil, err
	}
	if v.Config == nil {
		v.Config = &config.Server{}
	}
	return v, nil
}

func getServer() (*serverView, error) { return serverCall("", "GET", "/v1/server", nil) }

func showServer() error {
	v, err := getServer()
	if err != nil {
		return err
	}
	return v.show(v.print)
}

// show prints the helper's answer with -json, otherwise runs text. The
// invite and Boa's path are left out: they are secrets, which only "snake
// server invite" prints.
func (v *serverView) show(text func()) error {
	if !*asJSON {
		text()
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(v.raw, &m); err != nil {
		return err
	}
	if st, ok := m["status"].(map[string]any); ok {
		delete(st, "invite")
	}
	if c, ok := m["config"].(map[string]any); ok {
		delete(c, "ws_path")
	}
	return show(cleanValue(m), nil)
}

func (v *serverView) print() {
	var b strings.Builder
	v.write(&b)
	fmt.Print(clean(b.String()))
}

func (v *serverView) write(out io.Writer) {
	c := v.Config
	if v.FileError != "" {
		fmt.Fprintln(out, "the server's file cannot be read:", v.FileError)
	}
	fmt.Fprintln(out, "snakey server:", partState(c.On, v.Status.Running, v.Status.Error))
	if c.On {
		fmt.Fprintln(out, "  host:", firstOf(c.Host, "not set (snake server set host=NAME)"))
		fmt.Fprintln(out, "  protocols:", protocols(c))
		if c.Krait {
			fmt.Fprintf(out, "  Krait: %s the meeting point %s\n", map[bool]string{true: "waiting at", false: "not connected to"}[v.Status.KraitOnline], c.KraitMeet)
			fmt.Fprintln(out, "  Krait room (keep it private):", v.Status.KraitRoom)
		}
		fmt.Fprintln(out, "  tunnel network:", firstOf(c.Address, config.DefaultServerAddress))
		fmt.Fprintln(out, "  devices send:", firstOf(strings.Join(c.Routes, ", "), "everything"))
	}
	fmt.Fprintln(out, "gateway:", partState(c.Gateway.On, v.Gateway.Running, v.Gateway.Error))
	if v.Gateway.Running {
		fmt.Fprintf(out, "  on %s: devices set %s as their router (gateway) and %s as their DNS server\n",
			v.Gateway.Interface, v.Gateway.Address, v.Gateway.DNS)
	}
	fmt.Fprintln(out, "OpenVPN server:", partState(c.OpenVPN.On, v.OpenVPN.Running, v.OpenVPN.Error))
	if c.OpenVPN.On {
		port := c.OpenVPN.Port
		if port == 0 {
			port = config.DefaultOpenVPNPort
		}
		fmt.Fprintf(out, "  port: %d/%s\n", port, map[bool]string{true: "TCP", false: "UDP"}[c.OpenVPN.TCP])
		fmt.Fprintln(out, "  clients' network:", firstOf(c.OpenVPN.Network, config.DefaultOpenVPNNetwork))
	}
	fmt.Fprintln(out, "WireGuard server:", partState(c.WireGuard.On, v.WireGuard.Running, v.WireGuard.Error))
	if c.WireGuard.On {
		fmt.Fprintf(out, "  port: %d/UDP\n", c.WireGuard.UDPPort())
		fmt.Fprintln(out, "  clients' network:", firstOf(c.WireGuard.Network, config.DefaultWireGuardNetwork))
	}
	if v.Serving.AwakeError != "" {
		fmt.Fprintln(out, "this computer may fall asleep:", v.Serving.AwakeError)
	}
	if v.Serving.FirewallError != "" {
		fmt.Fprintln(out, "the firewall may keep devices out:", v.Serving.FirewallError)
	}
	if len(c.Devices)+len(c.Gateway.Devices)+len(c.OpenVPN.Clients)+len(c.WireGuard.Clients) == 0 {
		return
	}
	fmt.Fprintln(out)
	conn := map[string]string{}
	for _, s := range v.Status.Sessions {
		conn[strings.ToLower(s.Device)] = s.Transport + " from " + s.From
	}
	ovpn := map[string]string{}
	for _, s := range v.OpenVPN.Connected {
		ovpn[strings.ToLower(s.Name)] = "from " + s.From
	}
	wire := map[string]string{}
	for _, s := range v.WireGuard.Connected {
		wire[strings.ToLower(s.Name)] = "from " + s.From
	}
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "DEVICE\tKIND\tADDRESS\tCONNECTED")
	for _, d := range c.Devices {
		fmt.Fprintf(w, "%s\tsnakey\t%s\t%s\n", d.Name, firstOf(d.Address, "-"), firstOf(conn[strings.ToLower(d.Name)], "no"))
	}
	for _, d := range c.Gateway.Devices {
		fmt.Fprintf(w, "%s\tgateway\t%s\t-\n", d.Name, d.Address)
	}
	for _, d := range c.OpenVPN.Clients {
		fmt.Fprintf(w, "%s\tOpenVPN\t%s\t%s\n", d.Name, d.Address, firstOf(ovpn[strings.ToLower(d.Name)], "no"))
	}
	for _, d := range c.WireGuard.Clients {
		fmt.Fprintf(w, "%s\tWireGuard\t%s\t%s\n", d.Name, d.Address, firstOf(wire[strings.ToLower(d.Name)], "no"))
	}
	w.Flush()
}

func partState(on, running bool, problem string) string {
	switch {
	case !on:
		return "off"
	case problem != "":
		return "on, but " + problem
	case !running:
		return "on, still starting (snake server shows how it went)"
	}
	return "running"
}

func protocols(c *config.Server) string {
	var out []string
	if c.MambaPort != 0 {
		out = append(out, fmt.Sprintf("Mamba %d/UDP", c.MambaPort))
	}
	if c.Krait {
		out = append(out, "Krait")
	}
	if c.CobraPort != 0 {
		out = append(out, fmt.Sprintf("Cobra %d/TCP", c.CobraPort))
	}
	if !c.NoViper {
		out = append(out, fmt.Sprintf("Viper %d/UDP", c.Port))
	}
	if c.WS {
		out = append(out, fmt.Sprintf("Boa %d/TCP", c.Port))
	}
	return firstOf(strings.Join(out, ", "), "none")
}

// changeServer makes edit on a fresh reading of the setup and sends it.
// The helper can save a change and still answer an error (a part could
// not start), and an answer can be lost: after an error the setup is read
// again, and the error says "saved" when it holds the change. For that
// edit must change nothing when made a second time. When something else
// (a paired device, an app, another command) changed the setup between
// reading and sending, the helper refuses and the edit is made again.
func changeServer(edit func(*config.Server) error) (*serverView, error) {
	for try := 1; ; try++ {
		v, err := changeOnce(edit)
		var e *apiError
		if try < 50 && errors.As(err, &e) && e.code == http.StatusConflict {
			continue
		}
		return v, err
	}
}

func changeOnce(edit func(*config.Server) error) (*serverView, error) {
	v, err := getServer()
	if err != nil {
		return nil, err
	}
	if v.FileError != "" {
		return nil, errors.New("the server's file cannot be read: " + v.FileError)
	}
	var got struct{ Config json.RawMessage }
	if err := json.Unmarshal(v.raw, &got); err != nil {
		return nil, err
	}
	// The setup is sent back whole. No setup yet comes as null.
	if len(got.Config) > 0 {
		if newer, err := drops(got.Config, v.Config); err != nil {
			return nil, err
		} else if newer {
			return nil, errNewer
		}
	}
	if err := edit(v.Config); err != nil {
		return nil, err
	}
	out, err := serverCall(v.Revision, "PUT", "/v1/server", v.Config)
	if err == nil {
		return out, nil
	}
	var e *apiError
	if errors.As(err, &e) && e.code == http.StatusConflict {
		return nil, err
	}
	now, rerr := getServer()
	if rerr != nil {
		return nil, err
	}
	before, _ := json.Marshal(now.Config)
	if edit(now.Config) != nil {
		return nil, err
	}
	if after, _ := json.Marshal(now.Config); string(before) != string(after) {
		return nil, err
	}
	return nil, savedError{err}
}

// savedError: the change is saved, though a part could not start.
type savedError struct{ error }

func (e savedError) Error() string { return "saved, but " + e.error.Error() }
func (e savedError) Unwrap() error { return e.error }

// startWait is how long changeAndWait waits for a part to start.
var startWait = 10 * time.Second

// changeAndWait is changeServer that then waits until each part that is
// on runs or says why not: openvpn starts after the helper answered.
func changeAndWait(edit func(*config.Server) error) (*serverView, error) {
	v, err := changeServer(edit)
	for end := time.Now().Add(startWait); err == nil && v.starting() && time.Now().Before(end); {
		time.Sleep(200 * time.Millisecond)
		if now, err := getServer(); err == nil {
			v = now
		}
	}
	return v, err
}

func (v *serverView) starting() bool {
	c := v.Config
	return c.On && !v.Status.Running && v.Status.Error == "" ||
		c.Gateway.On && !v.Gateway.Running && v.Gateway.Error == "" ||
		c.OpenVPN.On && !v.OpenVPN.Running && v.OpenVPN.Error == "" ||
		c.WireGuard.On && !v.WireGuard.Running && v.WireGuard.Error == ""
}

func switchServer(args []string, on bool) error {
	part := "snakey"
	if len(args) == 1 {
		part = strings.ToLower(args[0])
	}
	if len(args) > 1 || !slices.Contains([]string{"snakey", "gateway", "openvpn", "wireguard"}, part) {
		return errors.New("name one part: snakey, gateway, openvpn or wireguard")
	}
	v, err := changeAndWait(func(c *config.Server) error {
		switch part {
		case "gateway":
			c.Gateway.On = on
		case "openvpn":
			c.OpenVPN.On = on
		case "wireguard":
			c.WireGuard.On = on
		default:
			c.On = on
		}
		return nil
	})
	if err != nil {
		return err
	}
	return v.show(v.print)
}

func setServer(args []string) error {
	if len(args) == 0 {
		return errors.New("write what to change, like host=vpn.example.org (snake server help lists the settings)")
	}
	var stale []string
	v, err := changeAndWait(func(c *config.Server) error {
		before := *c
		// A new server gets its ports when it is first switched on, but
		// only while none is set: set them now, or naming one protocol
		// would switch the others off.
		if c.Cert == "" && c.Port == 0 && !c.UsesMambaKey() && !c.NoViper {
			c.Port, c.MambaPort = config.DefaultServerPort, config.DefaultServerMambaPort
		}
		for _, a := range args {
			k, val, ok := strings.Cut(a, "=")
			if !ok {
				return fmt.Errorf("%q: write key=value", a)
			}
			if err := setOne(c, strings.ToLower(k), strings.TrimSpace(val)); err != nil {
				return err
			}
		}
		// Not when it changes nothing: changeOnce runs this once more
		// to see whether a change was saved.
		if s := staleProfiles(&before, c); s != nil {
			stale = s
		}
		return nil
	})
	var saved savedError
	if err == nil || errors.As(err, &saved) {
		for _, kind := range stale {
			fmt.Fprintf(os.Stderr, "The %s profiles handed out before no longer work: remove those clients and add them again.\n", kind)
		}
	}
	if err != nil {
		return err
	}
	return v.show(v.print)
}

// staleProfiles names the servers whose clients cannot connect any more
// after a change: their port, and UDP or TCP, are written into each
// client's profile.
func staleProfiles(was, is *config.Server) []string {
	var out []string
	port := func(n, usual int) int {
		if n == 0 {
			return usual
		}
		return n
	}
	a, b := was.OpenVPN, is.OpenVPN
	if len(b.Clients) > 0 && (a.TCP != b.TCP || port(a.Port, config.DefaultOpenVPNPort) != port(b.Port, config.DefaultOpenVPNPort)) {
		out = append(out, "OpenVPN")
	}
	if len(is.WireGuard.Clients) > 0 && port(was.WireGuard.Port, config.DefaultWireGuardPort) != port(is.WireGuard.Port, config.DefaultWireGuardPort) {
		out = append(out, "WireGuard")
	}
	return out
}

func setOne(c *config.Server, key, val string) error {
	onOff := func(to *bool, invert bool) error {
		switch strings.ToLower(val) {
		case "on", "yes", "true":
			*to = !invert
		case "off", "no", "false":
			*to = invert
		default:
			return fmt.Errorf("%s is on or off", key)
		}
		return nil
	}
	number := func(to *int, least, most int) error {
		n, err := strconv.Atoi(val)
		if err != nil || n < least || n > most {
			return fmt.Errorf("%s is a number from %d to %d", key, least, most)
		}
		*to = n
		return nil
	}
	// A protocol with a port of its own: on, off or the port.
	port := func(to *int) error {
		switch strings.ToLower(val) {
		case "on":
			if *to == 0 {
				*to = config.DefaultServerMambaPort
			}
			return nil
		case "off":
			*to = 0
			return nil
		}
		if number(to, 1, 65535) != nil {
			return fmt.Errorf("%s is on, off or a port from 1 to 65535", key)
		}
		return nil
	}
	switch key {
	case "host":
		c.Host = val
	case "mamba":
		return port(&c.MambaPort)
	case "cobra":
		return port(&c.CobraPort)
	case "krait":
		return onOff(&c.Krait, false)
	case "krait-meet":
		c.KraitMeet = val
	case "krait-stun":
		c.KraitSTUN = nil
		for _, s := range strings.Split(val, ",") {
			if s = strings.TrimSpace(s); s != "" {
				c.KraitSTUN = append(c.KraitSTUN, s)
			}
		}
	case "viper":
		return onOff(&c.NoViper, true)
	case "boa":
		return onOff(&c.WS, false)
	case "port":
		return number(&c.Port, 1, 65535)
	case "routes":
		c.Routes = nil
		if val == "" || strings.EqualFold(val, "everything") {
			return nil
		}
		for _, r := range strings.Split(val, ",") {
			if r = strings.TrimSpace(r); r != "" {
				c.Routes = append(c.Routes, r)
			}
		}
	case "address":
		c.Address = val
	case "mtu":
		return number(&c.MTU, 0, 65535)
	case "passthrough":
		return onOff(&c.Passthrough, false)
	case "bbr":
		var on bool
		if err := onOff(&on, false); err != nil {
			return err
		}
		if c.Congestion = ""; on {
			c.Congestion = "bbr"
		}
	case "interface":
		c.Gateway.Interface = val
	case "openvpn-port":
		return number(&c.OpenVPN.Port, 1, 65535)
	case "openvpn-tcp":
		return onOff(&c.OpenVPN.TCP, false)
	case "openvpn-network":
		c.OpenVPN.Network = val
	case "wireguard-port":
		return number(&c.WireGuard.Port, 1, 65535)
	case "wireguard-network":
		c.WireGuard.Network = val
	case "awake":
		return onOff(&c.AllowSleep, true)
	default:
		return fmt.Errorf("no setting %q (snake server help lists them)", key)
	}
	return nil
}

func invite() error {
	v, err := getServer()
	if err != nil {
		return err
	}
	switch {
	case !v.Config.On:
		return errors.New("the snakey server is off (snake server on)")
	case v.Status.Invite == "":
		return errors.New(firstOf(v.Status.InviteError, v.Status.Error, "the server has no invite yet"))
	}
	inv := clean(v.Status.Invite)
	return show(map[string]string{"invite": inv}, func() {
		fmt.Println(inv)
		fmt.Fprintln(os.Stderr, "Only devices you added can connect with it. Keep it private all the same.")
	})
}

// --- devices

// goodDeviceName: one line of up to 40 characters that all show, as the
// helper asks of paired devices. A device code comes from another device,
// so its name could otherwise hold terminal control sequences.
func goodDeviceName(n string) error {
	if n == "" {
		return errors.New("give the device a name with -name")
	}
	if !utf8.ValidString(n) || utf8.RuneCountInString(n) > 40 || strings.ContainsFunc(n, func(r rune) bool { return !shows(r) }) {
		return errors.New("a device name is one line of up to 40 letters, without control characters")
	}
	if n == "." || n == ".." {
		return fmt.Errorf("a device cannot be called %q", n)
	}
	return nil
}

func nameTaken(c *config.Server, name string) error {
	for _, n := range deviceNames(c) {
		if strings.EqualFold(n, name) {
			return fmt.Errorf("a device is already called %q", n)
		}
	}
	return nil
}

func deviceNames(c *config.Server) []string {
	var out []string
	for _, d := range c.Devices {
		out = append(out, d.Name)
	}
	for _, d := range c.Gateway.Devices {
		out = append(out, d.Name)
	}
	for _, d := range c.OpenVPN.Clients {
		out = append(out, d.Name)
	}
	for _, d := range c.WireGuard.Clients {
		out = append(out, d.Name)
	}
	return out
}

// deviceCodePrefix starts the code a device shows (snakey-protocol,
// cmd/snakey/devicecode.go): its name and public keys.
const deviceCodePrefix = "snakey-device:"

// codeOf is the code of a device, read back by parseDevice.
func codeOf(d config.ServerDevice) string {
	b, _ := json.Marshal(struct {
		V        int    `json:"v"`
		Name     string `json:"name,omitempty"`
		Pin      string `json:"pin"`
		MambaKey string `json:"mamba_key,omitempty"`
	}{1, d.Name, d.Pin, d.MambaKey})
	return deviceCodePrefix + base64.RawURLEncoding.EncodeToString(b)
}

func parseDevice(s string) (config.ServerDevice, error) {
	var d config.ServerDevice
	if s = strings.TrimSpace(s); auth.ValidPin(s) {
		d.Pin = s
		return d, nil
	}
	code, ok := strings.CutPrefix(s, deviceCodePrefix)
	if !ok {
		return d, fmt.Errorf("give a device code (%s…), a pin (%s…) or the IP address of a device that uses the gateway", deviceCodePrefix, auth.PinPrefix)
	}
	var m struct {
		V        int
		Name     string
		Pin      string
		MambaKey string `json:"mamba_key"`
	}
	b, err := base64.RawURLEncoding.DecodeString(code)
	if err != nil || json.Unmarshal(b, &m) != nil {
		return d, errors.New("the device code is damaged; copy the whole line")
	}
	if m.V != 1 {
		return d, fmt.Errorf("this device code is version %d; this program understands version 1", m.V)
	}
	if !auth.ValidPin(m.Pin) {
		return d, errors.New("the device code has no valid pin")
	}
	return config.ServerDevice{Name: strings.TrimSpace(m.Name), Pin: m.Pin, MambaKey: m.MambaKey}, nil
}

func addDevice(args []string) error {
	fs := flag.NewFlagSet("server add", flag.ContinueOnError)
	name := fs.String("name", "", "the device's name")
	key := fs.String("mamba-key", "", "the device's Mamba key, when it shows only a pin")
	pos, err := flags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("give one device code, pin or IP address")
	}
	if a, err := netip.ParseAddr(pos[0]); err == nil {
		return nameGatewayDevice(strings.TrimSpace(*name), a)
	}
	d, err := parseDevice(pos[0])
	if err != nil {
		return err
	}
	if n := strings.TrimSpace(*name); n != "" {
		d.Name = n
	}
	if *key != "" {
		d.MambaKey = *key
	}
	if err := goodDeviceName(d.Name); err != nil {
		return err
	}
	if d.MambaKey != "" {
		if _, err := mamba.ParseKey(d.MambaKey); err != nil {
			return errors.New("the Mamba key is not valid; copy it as the device shows it")
		}
	}
	v, err := changeServer(func(c *config.Server) error {
		for _, x := range c.Devices {
			if x.Pin != d.Pin {
				continue
			}
			if x.Name == d.Name && x.MambaKey == d.MambaKey {
				return nil
			}
			return fmt.Errorf("this device is already here as %q; remove it first to change it", x.Name)
		}
		if err := nameTaken(c, d.Name); err != nil {
			return err
		}
		c.Devices = append(c.Devices, d)
		return nil
	})
	if err != nil {
		return err
	}
	return v.show(func() {
		fmt.Println("added", d.Name)
		if d.MambaKey == "" && v.Config.UsesMambaKey() {
			fmt.Println("without its Mamba key it cannot use Mamba, Krait or Cobra")
		}
		if !v.Config.On {
			fmt.Println("the snakey server is off: snake server on")
			return
		}
		fmt.Println("give it the invite: snake server invite")
	})
}

func nameGatewayDevice(name string, a netip.Addr) error {
	if err := goodDeviceName(name); err != nil {
		return err
	}
	a = a.Unmap()
	if !a.Is4() {
		return errors.New("devices use the gateway with their IPv4 address, like 192.168.1.31")
	}
	v, err := changeServer(func(c *config.Server) error {
		for _, x := range c.Gateway.Devices {
			if x.Address != a.String() {
				continue
			}
			if x.Name == name {
				return nil
			}
			return fmt.Errorf("%s is already called %q; remove it first to change it", a, x.Name)
		}
		if err := nameTaken(c, name); err != nil {
			return err
		}
		c.Gateway.Devices = append(c.Gateway.Devices, config.GatewayDevice{Name: name, Address: a.String()})
		return nil
	})
	if err != nil {
		return err
	}
	return v.show(func() { fmt.Printf("%s is called %s now\n", a, name) })
}

func removeDevice(args []string) error {
	if len(args) != 1 {
		return errors.New("name one device or client")
	}
	v, err := getServer()
	if err != nil {
		return err
	}
	// Names are unique across the lists, ignoring case.
	name := ""
	for _, n := range deviceNames(v.Config) {
		if strings.EqualFold(n, strings.TrimSpace(args[0])) {
			name = n
		}
	}
	if name == "" {
		return fmt.Errorf("no device %q (snake server lists them)", args[0])
	}
	if vpn := vpnOf(v.Config, name); vpn != "" {
		out, err := serverCall("", "DELETE", "/v1/server/"+vpn+"/clients/"+url.PathEscape(name), nil)
		if err != nil {
			// The answer can be lost after the client is gone.
			now, rerr := getServer()
			if rerr != nil || vpnOf(now.Config, name) != "" {
				return err
			}
			out = now
		}
		v = out
	} else {
		v, err = changeServer(func(c *config.Server) error {
			c.Devices = slices.DeleteFunc(c.Devices, func(x config.ServerDevice) bool { return x.Name == name })
			c.Gateway.Devices = slices.DeleteFunc(c.Gateway.Devices, func(x config.GatewayDevice) bool { return x.Name == name })
			return nil
		})
		if err != nil {
			return err
		}
	}
	return v.show(func() { fmt.Println("removed", clean(name)) })
}

// vpnOf is the VPN server ("openvpn", "wireguard") name is a client of,
// "" for none.
func vpnOf(c *config.Server, name string) string {
	switch {
	case slices.ContainsFunc(c.OpenVPN.Clients, func(x config.OpenVPNClient) bool { return x.Name == name }):
		return "openvpn"
	case slices.ContainsFunc(c.WireGuard.Clients, func(x config.WireGuardClient) bool { return x.Name == name }):
		return "wireguard"
	}
	return ""
}

// addVPN adds a client of the VPN server vpn ("openvpn" or "wireguard")
// and writes its profile. The profile
// holds the client's private key, which the helper hands out once and
// does not keep: the file is made before the client, so that a folder
// that cannot be written to does not lose it.
func addVPN(vpn string, args []string) error {
	fs := flag.NewFlagSet("server "+vpn+" add", flag.ContinueOnError)
	host := fs.String("host", "", "the name or address this device dials (default: the server's)")
	file := fs.String("o", "", "the profile's file (default: the name with .ovpn or .conf)")
	pos, err := flags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("name one device")
	}
	name := strings.TrimSpace(pos[0])
	if err := goodDeviceName(name); err != nil {
		return err
	}
	v, err := getServer()
	if err != nil {
		return err
	}
	if err := nameTaken(v.Config, name); err != nil {
		return err
	}
	if *file == "" {
		*file = fileName(name) + ".ovpn"
		if vpn == "wireguard" {
			*file = tunnelName(name) + ".conf"
		}
	}
	// Interrupted now, the helper would still add the client, and its
	// profile would be gone: finish first, or say so at the second try.
	stop := make(chan os.Signal, 2)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(stop)
	// Ctrl-C also ends what the output is piped to ("| tee"): writing to
	// it must not end this program either. Never read: not an interrupt.
	pipe := make(chan os.Signal, 1)
	signal.Notify(pipe, syscall.SIGPIPE)
	defer signal.Stop(pipe)
	on := v.Config.OpenVPN.On
	if vpn == "wireguard" {
		on = v.Config.WireGuard.On
	}
	return writeProfile(vpn, name, *host, *file, on, stop)
}

func writeProfile(vpn, name, host, file string, on bool, stop <-chan os.Signal) error {
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s exists already: name another file with -o", file)
	}
	if err != nil {
		return err
	}
	var out struct{ Name, Profile string }
	added := make(chan error, 1)
	go func() {
		added <- callFor(serverWait, "", "POST", "/v1/server/"+vpn+"/clients", map[string]string{"name": name, "host": host}, &out)
	}()
	for stops, waiting := 0, true; waiting; {
		select {
		case err = <-added:
			waiting = false
		case <-stop:
			if stops++; stops == 1 {
				fmt.Fprintln(os.Stderr, "finishing: the profile is handed out only once (interrupt again to lose it)")
				continue
			}
			f.Close()
			os.Remove(file)
			return fmt.Errorf("stopped: if snake server lists %s, its profile is lost: remove it and add it again", name)
		}
	}
	if err != nil {
		f.Close()
		os.Remove(file)
		// The helper refuses only what it did not add; without an answer
		// of its own, the client may be there.
		var e *apiError
		if errors.As(err, &e) && e.code != http.StatusBadGateway { // 502: another computer's answer was lost
			return err
		}
		if now, rerr := getServer(); rerr == nil && nameTaken(now.Config, name) != nil {
			return fmt.Errorf("%w\n%s was added, but its profile was lost and cannot be made again: remove it (snake server remove) and add it again", err, name)
		}
		return err
	}
	_, werr := f.WriteString(out.Profile)
	if err := f.Close(); werr == nil {
		werr = err
	}
	if werr != nil {
		os.Remove(file)
		fmt.Println(out.Profile)
		return fmt.Errorf("%w\nthe profile could not be written, so it is printed above: keep it, it cannot be made again", werr)
	}
	return show(map[string]string{"name": name, "file": file}, func() {
		fmt.Printf("added %s; its profile is in %s\n", name, file)
		fmt.Println("It holds the device's private key: move it there safely, then delete it here.")
		if !on {
			fmt.Printf("the server is off: snake server on %s\n", vpn)
		}
	})
}

// fileName is name without what a file name cannot hold on some system.
func fileName(name string) string {
	s := strings.Map(func(r rune) rune {
		if strings.ContainsRune(`/\:*?"<>|`, r) {
			return '-'
		}
		return r
	}, name)
	return firstOf(strings.Trim(s, ". "), "client")
}

// tunnelName is name as the name of a WireGuard file: the WireGuard
// programs name the tunnel after the file, and wg-quick and the Android
// app take only 15 of these characters.
func tunnelName(name string) string {
	s := strings.Map(func(r rune) rune {
		if r < 0x80 && (r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || strings.ContainsRune("_=+.-", r)) {
			return r
		}
		return '-'
	}, name)
	s = strings.TrimLeft(s, ".-")
	return firstOf(strings.TrimRight(s[:min(len(s), 15)], ".-"), "client")
}

// --- pairing by icons

// typed is a line and when it was typed.
type typed struct {
	text string
	at   time.Time
}

// readLines reads in until it ends.
func readLines(in io.Reader) <-chan typed {
	lines := make(chan typed, 64)
	go func() {
		defer close(lines)
		r := bufio.NewReader(in)
		for {
			l, err := r.ReadString('\n')
			if l != "" {
				select {
				case lines <- typed{l, time.Now()}:
				default: // far more than answers: not a person
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return lines
}

// yesOrNo reads an answer; ok is false for anything else.
func yesOrNo(s string) (yes, ok bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "yes", "y":
		return true, true
	case "no", "n":
		return false, true
	}
	return false, false
}

type pairIcon struct {
	N    int    `json:"n"`
	Name string `json:"name"`
}

func sayPairIcons(w io.Writer, icons []pairIcon) {
	for i, ic := range icons {
		fmt.Fprintf(w, "  %d. %s\n", i+1, ic.Name)
	}
}

type pairReply struct {
	ID    string `json:"id"`
	State string `json:"state"`
	// Enter: icons to enter on the device (a wait), or that this side
	// enters them (a join, where it is true).
	Enter json.RawMessage `json:"enter,omitempty"`
	Older *struct {
		From  string     `json:"from"`
		Icons []pairIcon `json:"icons"`
	} `json:"older,omitempty"`
	OlderRefused bool       `json:"older_refused,omitempty"`
	OlderAgain   bool       `json:"older_again,omitempty"`
	Icons        []pairIcon `json:"icons,omitempty"`
	From         string     `json:"from,omitempty"`
	Device       string     `json:"device,omitempty"`
	Error        string     `json:"error,omitempty"`
	Addresses    []string   `json:"addresses,omitempty"`
	Nearby       bool       `json:"nearby"`
}

// pairPoll is how often the pairing's state is read.
var pairPoll = time.Second

func pairDevice(args []string) error {
	fs := flag.NewFlagSet("server pair", flag.ContinueOnError)
	name := fs.String("name", "", "the device's name (default: its own)")
	pos, err := flags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return errors.New("name the device with -name")
	}
	stop, end := stopSignals()
	defer end()
	return pairWith(serverPairing, strings.TrimSpace(*name), os.Stdin, stop)
}

// toEnter reads the icons to enter on the device from the helper's answer.
// An older helper gives none.
func toEnter(raw json.RawMessage) (icons pair.Entered, ok bool) {
	var enter []snakeypair.ColorIcon
	if json.Unmarshal(raw, &enter) != nil || len(enter) != pair.EntryCount {
		return icons, false
	}
	for i, c := range enter {
		if c.N < 0 || c.N >= len(pair.IconNames) || c.Color < 0 || c.Color >= len(pair.ColorNames) {
			return icons, false
		}
		icons[i] = pair.ColorIcon{Icon: c.N, Color: c.Color}
	}
	return icons, true
}

// pairing is what a wait for a device is for.
type pairing struct{ path, intro, done string }

var serverPairing = pairing{"/v1/server/pair", "In its Snake app, choose to pair with a server by icons.", "paired"}

// pairWith runs one pairing: it shows where devices reach this computer
// and the icons to enter there. For a device of an older version, which
// shows icons to compare, it asks first whether to (the helper has not
// checked anything about it) and then whether they match; with an older
// helper that is the only way. in is read from the start and each line's
// time kept, so a line typed before a question is asked answers nothing.
func pairWith(p pairing, name string, in io.Reader, stop <-chan os.Signal) error {
	say := io.Writer(os.Stdout)
	if *asJSON {
		say = os.Stderr
	}
	var st pairReply
	if err := call("POST", p.path, map[string]any{"name": name, "colors": true}, &st); err != nil {
		return err
	}
	id := st.ID
	path := p.path + "/" + url.PathEscape(id)
	over := false
	defer func() {
		if !over {
			call("POST", path+"/cancel", nil, &pairReply{}) // nobody is left to answer
		}
	}()

	lines := readLines(in)
	fmt.Fprintln(say, "Waiting for a device. "+p.intro)
	if len(st.Addresses) > 0 {
		if st.Nearby {
			fmt.Fprintln(say, "If it does not list this computer, type one of these addresses there:")
		} else {
			fmt.Fprintln(say, "Type one of these addresses there:")
		}
		for _, a := range st.Addresses {
			fmt.Fprintln(say, "  "+a)
		}
	}
	if icons, ok := toEnter(st.Enter); ok {
		fmt.Fprintln(say, "Enter these icons on the device, with their colors, in this order:")
		pairterm.Entered(say, icons)
	} else if len(st.Enter) > 0 && string(st.Enter) != "null" {
		return errors.New("this command cannot show the icons of the helper: update both to the same version")
	}
	tick := time.NewTicker(pairPoll)
	defer tick.Stop()
	const (
		none    = iota
		wanted  // compare icons with the older device at all?
		same    // are they the same?
		settled // nothing more to ask
	)
	question, askedAt := none, time.Time{}
	ask := func(q int, text string) {
		question, askedAt = q, time.Now()
		fmt.Fprint(say, text)
	}
	askSame := func(from string, icons []pairIcon) {
		fmt.Fprintf(say, "\nA device connected from %s. Compare these icons with the ones it shows, in order:\n", from)
		sayPairIcons(say, icons)
		ask(same, "Are they the same? [yes/no] ")
		askedAt = time.Now()
	}
	ended, stopping, refused, again, bad := false, false, false, false, 0
	// cancel asks the helper to stop. A device that is being added just
	// then stays added, so the outcome is still waited for.
	cancel := func() error {
		stopping = true
		return call("POST", path+"/cancel", nil, &st)
	}
	for {
		switch st.State {
		case "waiting":
			if st.OlderAgain && !again {
				fmt.Fprintln(say, "\nA device with an older version connected, which asks for 7 icons. Update it, or stop there and connect again: then you can compare icons with it.")
			}
			again = st.OlderAgain
			if st.OlderRefused && !refused {
				refused = true
				fmt.Fprintln(say, "\nA device with an older version was turned away: to compare icons with it, stop and start again.")
			}
			switch {
			case st.Older != nil && question == none:
				fmt.Fprintf(say, "\nA device connected from %s that cannot take the icons above, most likely an older version.\n", st.Older.From)
				ask(wanted, "Compare other icons with it instead? Say no if it is not yours. [yes/no] ")
			case st.Older == nil && (question == wanted || question == same):
				question = settled // one older device per wait
				fmt.Fprintln(say, "\nThat device has gone. The icons above can still be entered.")
			}
			if ended && (question == wanted || question == same) && !stopping {
				question = settled
				fmt.Fprintln(say, "no answer")
			}
		case "icons": // an older helper
			if question == none {
				askSame(st.From, st.Icons)
			}
			if ended && question == same && !stopping {
				fmt.Fprintln(say, "no answer")
				if err := cancel(); err != nil {
					return err
				}
				continue
			}
		case "done":
			over = true
			return show(st, func() { fmt.Println(p.done+":", clean(st.Device)) })
		case "failed", "canceled":
			over = true
			return errors.New(firstOf(st.Error, "pairing stopped"))
		}
		select {
		case <-stop:
			if stopping {
				return errors.New("pairing stopped")
			}
			if err := cancel(); err != nil {
				return err
			}
		case l, ok := <-lines:
			if !ok {
				lines, ended = nil, true
				continue
			}
			if question != wanted && question != same || stopping || !l.at.After(askedAt) {
				continue
			}
			yes, ok := yesOrNo(l.text)
			if !ok {
				fmt.Fprint(say, "Write yes or no: ")
				continue
			}
			if question == wanted {
				question = settled
				if yes && st.Older != nil {
					askSame(st.Older.From, st.Older.Icons)
				} else {
					fmt.Fprintln(say, "Still waiting for the icons above to be entered.")
				}
				continue
			}
			question = settled
			if err := call("POST", path+"/answer", map[string]bool{"match": yes}, &st); err != nil {
				// The device may have gone just before: the state says why.
				var now pairReply
				if call("GET", p.path, nil, &now) != nil || now.ID != id || now.State == "icons" {
					return err
				}
				st = now
				if st.State == "waiting" {
					fmt.Fprintln(say, "That device has gone. The icons above can still be entered.")
				}
			}
			if yes && st.State == "other" {
				fmt.Fprintln(say, "Now confirm on the device.")
			}
		case <-tick.C:
			var now pairReply
			if err := call("GET", p.path, nil, &now); err != nil {
				if bad++; bad < 5 {
					continue
				}
				return err
			}
			bad = 0
			if now.ID != id {
				over = true
				return errors.New("another pairing was started instead of this one")
			}
			st = now
		}
	}
}
