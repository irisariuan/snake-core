package ovpnsrv

// dropTo: openvpn keeps the service's account on Windows (it has no
// user and group options there).
func dropTo() (string, string) { return "", "" }

// trustDir: on Windows RunDir is Dir, which the service's folder's
// access list keeps to SYSTEM and administrators.
func trustDir(dir string) error { return nil }
