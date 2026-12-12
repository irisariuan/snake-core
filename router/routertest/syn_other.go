//go:build !linux

package routertest

import "net"

const seesDSCP = false

func listen(addr string) (net.Listener, error) { return net.Listen("tcp", addr) }

func synDSCP(net.Conn) int { return -1 }
