package ovpnsrv

import "os"

func init() { testProgram = os.Getenv("SNAKE_TEST_OPENVPN") }
