package daemon

import (
	"fmt"

	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/snakeypair"
	"github.com/irisariuan/snake-core/shared/synchome"
)

// newSyncHome makes the place where the person's other devices leave what they
// share (synchome.Home), off until its Start and until the person switches it
// on. This computer cannot read it. Devices pair and connect as those do that
// manage this computer, from its networks only, but with keys, a list and a
// port of their own. Who manages this computer has no say in it: its calls are
// not in controlled.
func (d *Daemon) newSyncHome() {
	dir, settings := synchome.Paths(d.path)
	d.sync = synchome.NewHome(synchome.HomeOptions{
		Dir: dir, Path: settings,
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
