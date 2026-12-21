package ovpnsrv

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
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
	if pf := programRoots(); len(pf) > 0 {
		try = append(try, filepath.Join(pf[0], "OpenVPN", "bin", "openvpn.exe"))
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

// trusted: p is a file under Program Files, where only administrators
// may change files; real is its own path (links followed), the one to
// run. OpenVPN installed in another folder (its installer's custom
// folder, which before 2.6.9 kept the rights of the folder above, such
// as C:\ where any user may change files) is not run by the helper.
func trusted(p string) (real string, ok bool) {
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", false
	}
	if real, err = filepath.Abs(real); err != nil {
		return "", false
	}
	if fi, err := os.Stat(real); err != nil || !fi.Mode().IsRegular() {
		return "", false
	}
	for _, pf := range programRoots() {
		rel, err := filepath.Rel(pf, real)
		if err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel) {
			return real, true
		}
	}
	return "", false
}

// programRoots are the Program Files folders, as Windows knows them
// (not from the environment, which the person may set for an elevated
// installer), 64-bit first. None if Windows does not say.
func programRoots() []string {
	var roots []string
	for _, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_ProgramFiles, windows.FOLDERID_ProgramFilesX86} {
		if p, err := windows.KnownFolderPath(id, 0); err == nil && p != "" {
			roots = append(roots, p)
		}
	}
	return roots
}

// Registered is the openvpn program OpenVPN's installer recorded, or ""
// when OpenVPN is not installed.
func Registered() string { return registryOpenVPN() }

// childEnv: the service's own environment (openvpn.exe points OpenSSL
// at its own folder when OPENSSL_CONF is not set; openvpn win32.c).
func childEnv() []string { return nil }
