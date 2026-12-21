package ovpnsrv

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// findPlaces: beside the helper, then where OpenVPN's own installer put
// it (its registry entry, then its default folder).
func findPlaces() []string {
	var try []string
	if exe, err := os.Executable(); err == nil {
		d := filepath.Dir(exe)
		try = append(try, filepath.Join(d, "openvpn", "openvpn.exe"), filepath.Join(d, "openvpn.exe"))
	}
	if p := registryOpenVPN(); p != "" {
		try = append(try, p)
	}
	if pf := os.Getenv("ProgramFiles"); pf != "" {
		try = append(try, filepath.Join(pf, "OpenVPN", "bin", "openvpn.exe"))
	}
	return try
}

// registryOpenVPN is the program OpenVPN's installer recorded
// (HKLM\SOFTWARE\OpenVPN exe_path; openvpn-build windows-msi/msi.wxs).
func registryOpenVPN() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\OpenVPN`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer k.Close()
	p, _, err := k.GetStringValue("exe_path")
	if err != nil {
		return ""
	}
	return p
}

// trusted: under Program Files (only administrators may change it), or
// what OpenVPN's installer recorded in the machine's registry (only
// administrators may write there).
func trusted(p string) bool {
	if r := registryOpenVPN(); r != "" && strings.EqualFold(filepath.Clean(r), filepath.Clean(p)) {
		return true
	}
	for _, v := range []string{"ProgramFiles", "ProgramFiles(x86)"} {
		pf := os.Getenv(v)
		if pf == "" {
			continue
		}
		rel, err := filepath.Rel(pf, p)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel) {
			return true
		}
	}
	return false
}

// childEnv: the service's own environment.
func childEnv() []string { return nil }
