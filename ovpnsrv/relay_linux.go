package ovpnsrv

import "net"

// pin: Linux has no relay outside the tests.
func pin(*net.TCPConn, bool) error { return nil }
