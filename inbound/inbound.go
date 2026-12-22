// Package inbound lets other devices reach the ports this computer
// serves on, where the system's firewall would refuse them.
//
// Only Windows is handled: Windows Firewall refuses unasked inbound
// connections by default. A Linux firewall (ufw, firewalld) is left to
// its administrator, as is the macOS application firewall (off by
// default).
package inbound

// Rule lets inbound connections reach Program on Ports.
type Rule struct {
	// Name names the rule in the firewall; Set replaces rules of the
	// same name.
	Name    string
	Program string
	TCP     bool
	Ports   []int
	// Any: every protocol, without ports, instead.
	Any bool
	// RemoteIP limits who may connect ("": anyone), in netsh's words,
	// such as "LocalSubnet".
	RemoteIP string
	// LocalIP limits the addresses reached ("": any), the same way.
	LocalIP string
}

// Set makes the firewall hold exactly these rules among names (rules
// of a name in names that rules lack are removed).
func Set(names []string, rules []Rule) error { return set(names, rules) }

// Has tells whether the firewall has a rule of that name.
func Has(name string) bool { return has(name) }
