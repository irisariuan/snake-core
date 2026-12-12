//go:build openvpn3

// The OpenVPN 3 client library itself: it is written to be compiled as
// one unit from this file of its source tree.
#include <client/ovpncli.cpp>

// The C interface for Go, in the same unit (see the file).
#include "bridge_impl.hpp"
