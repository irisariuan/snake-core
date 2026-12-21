package ovpnsrv

// dropTo: openvpn keeps the service's account on Windows (it has no
// user and group options there).
func dropTo() (string, string) { return "", "" }
