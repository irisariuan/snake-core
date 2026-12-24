package daemon

import (
	"fmt"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/server"
	"github.com/irisariuan/snake-core/shared/config"
)

// The WireGuard server's clients (package server):
//
//	POST   /v1/server/wireguard/clients  {"name","host"} -> {"name","profile"}
//	DELETE /v1/server/wireguard/clients/{name}           -> the server view
//
// As with the OpenVPN server's, a profile (a WireGuard .conf) holds the
// client's private key, which the helper does not keep: it is handed out
// once. A removed client is refused at once.

// WireGuardAddClient adds a client and returns its configuration. host is
// what devices dial ("": the server's Host).
func (d *Daemon) WireGuardAddClient(name, host string) (string, error) {
	return d.addVPNClient(name, host, func(c *config.Server, name, host string) (string, error) {
		if _, err := server.FillWireGuard(&c.WireGuard); err != nil {
			return "", err
		}
		return server.AddWireGuardClient(&c.WireGuard, name, host)
	})
}

// WireGuardRemoveClient removes a client: its key is refused from then on.
func (d *Daemon) WireGuardRemoveClient(name string) error {
	return d.removeVPNClient(func(c *config.Server) error {
		n := len(c.WireGuard.Clients)
		c.WireGuard.Clients = slices.DeleteFunc(c.WireGuard.Clients, func(x config.WireGuardClient) bool { return strings.EqualFold(x.Name, name) })
		if len(c.WireGuard.Clients) == n {
			return fmt.Errorf("%w %q", errNoClient, name)
		}
		return nil
	})
}
