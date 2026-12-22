//go:build windows

package main

import (
	"log"

	"golang.org/x/sys/windows"
)

// A DLL asked for by its bare name comes from Windows' own folder
// only. Otherwise Windows goes on to look through %PATH%, where a
// folder ordinary users can write to is enough to run code as the
// system: the OpenSSL inside the OpenVPN client asks for "ZLIB1" that
// way (MSYS2 builds it with zlib-dynamic; crypto/comp/c_zlib.c), and
// neither Windows nor the helper has that file. wintun.dll is loaded
// with search flags of its own (next to this program).
func init() {
	if err := windows.SetDefaultDllDirectories(windows.LOAD_LIBRARY_SEARCH_SYSTEM32); err != nil {
		log.Fatalf("snaked: limit where DLLs are loaded from: %v", err)
	}
}
