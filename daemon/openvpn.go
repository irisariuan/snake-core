package daemon

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/ovpnsrv"
)

// The OpenVPN server's clients (package ovpnsrv):
//
//	POST   /v1/server/openvpn/clients  {"name","host"} -> {"name","profile"}
//	DELETE /v1/server/openvpn/clients/{name}           -> the server view
//
// A profile holds the client's private key, which the helper does not
// keep: it is handed out once. A removed client is refused at once.

var errNoClient = errors.New("no OpenVPN client is called")

// saved: c is the server's configuration now (setServerLocked saved it,
// whatever went wrong after).
func (d *Daemon) saved(c *config.Server) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.srvConf == c
}

// OpenVPNAddClient adds a client and returns its profile (.ovpn). host
// is what devices dial ("": the server's Host).
func (d *Daemon) OpenVPNAddClient(name, host string) (string, error) {
	name = strings.TrimSpace(name)
	if !goodName(name) {
		return "", errors.New("a device name is one line of up to 40 letters, without control characters")
	}
	d.srvMu.Lock()
	defer d.srvMu.Unlock()
	d.mu.Lock()
	cur := d.srvConf
	d.mu.Unlock()
	if cur == nil {
		cur = &config.Server{}
	}
	if nameTaken(cur, name) {
		return "", fmt.Errorf("a device is already called %q", name)
	}
	if host = strings.TrimSpace(host); host == "" {
		host = cur.Host
	}
	c := cloneServer(cur)
	if _, err := ovpnsrv.Fill(&c.OpenVPN); err != nil {
		return "", err
	}
	profile, err := ovpnsrv.AddClient(&c.OpenVPN, name, host)
	if err != nil {
		return "", err
	}
	if err := d.setServerLocked(c); err != nil && !d.saved(c) {
		return "", err
	} else if err != nil {
		// Saved, but the server did not start: that is in its status.
		// The profile is still handed out (its key is kept nowhere
		// else).
		d.logf("%v", err)
	}
	return profile, nil
}

// OpenVPNRemoveClient removes a client: its certificate is refused from
// then on.
func (d *Daemon) OpenVPNRemoveClient(name string) error {
	d.srvMu.Lock()
	defer d.srvMu.Unlock()
	d.mu.Lock()
	cur := d.srvConf
	d.mu.Unlock()
	if cur == nil {
		return fmt.Errorf("%w %q", errNoClient, name)
	}
	c := cloneServer(cur)
	n := len(c.OpenVPN.Clients)
	c.OpenVPN.Clients = slices.DeleteFunc(c.OpenVPN.Clients, func(x config.OpenVPNClient) bool { return strings.EqualFold(x.Name, name) })
	if len(c.OpenVPN.Clients) == n {
		return fmt.Errorf("%w %q", errNoClient, name)
	}
	if err := d.setServerLocked(c); err != nil && !d.saved(c) {
		return err
	} else if err != nil {
		d.logf("%v", err) // removed; the server's trouble is in its status
	}
	return nil
}
