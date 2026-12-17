//go:build !darwin

package mobile

// dropFlow: only the iPhone core keeps a packet device beside the
// daemon (apple.go).
func (c *Core) dropFlow() {}
