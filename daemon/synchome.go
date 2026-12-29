package daemon

import (
	"fmt"
	"net"

	"github.com/irisariuan/snake-core/server"
	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/snakeypair"
	"github.com/irisariuan/snake-core/shared/synchome"
)

// ownPort takes what the devices of this computer's servers send to it by their
// tunnel: only what syncs, so that they can sync away from home too. Pairing and
// managing this computer stay on its own networks.
func (d *Daemon) ownPort(port uint16) func(net.Conn) {
	if d.sync == nil {
		return nil
	}
	if c := d.sync.Config(); !c.On || c.TCPPort() != int(port) {
		return nil
	}
	return d.sync.Take
}

// tunnelsHere are how a device knows its tunnels to this computer.
func (d *Daemon) tunnelsHere() synchome.Tunnels {
	var t synchome.Tunnels
	d.mu.Lock()
	c := d.srvConf
	d.mu.Unlock()
	if c == nil {
		return t
	}
	if c.On {
		t.ServerPin = serverPin(c)
	}
	if c.WireGuard.On {
		t.WireGuardKey = server.WireGuardPublicKey(&c.WireGuard)
	}
	return t
}

// newSyncHome makes the place where the person's other devices leave what they
// share (synchome.Home), off until its Start and until the person switches it
// on. This computer cannot read it, unless it syncs too. Devices pair and
// connect as those do that manage this computer, from its networks only, but with
// keys, a list and a port of their own. Once paired they may also come through a tunnel (ownPort).
// Who manages this computer has no say in it: its calls are not in controlled.
func (d *Daemon) newSyncHome() {
	dir, settings := synchome.Paths(d.path)
	d.sync = synchome.NewHome(synchome.HomeOptions{
		Dir: dir, Path: settings, Tunnels: d.tunnelsHere,
		Manager: control.ManagerOptions{
			Options: control.Options{Allow: d.controlAllowed, Control: d.listenControl(), Logf: d.logf},
			Name:    computerName,
			Waits:   &d.waits,
			Pair:    func() snakeypair.WaitOptions { return d.waitOptions(d.pairServer()) },
			Changed: d.servesAnew,
			Taken: func(port int) error {
				if c := d.ctl.Config(); c.On && c.TCPPort() == port {
					return fmt.Errorf("port %d is where devices manage this computer: choose another", port)
				}
				return nil
			},
		},
	})
}
