//go:build windows

package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"github.com/irisariuan/snake-core/daemon"
	"github.com/irisariuan/snake-core/inbound"
	"github.com/irisariuan/snake-core/ovpnsrv"
	"github.com/irisariuan/snake-core/platform"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// install copies the helper and wintun.dll (which must lie next to this
// program) to %ProgramFiles%\Snake and registers the helper as a
// service of the system account that starts with Windows and is
// started again when it fails. It needs an administrator ("Run as
// administrator"; the app asks for it with the system's own prompt).
func install(args []string) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	owner := fs.String("socket-owner", "", "security identifier (S-1-...) of the user allowed to control the helper")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("install needs an administrator")
	}
	if *owner != "" {
		if _, err := windows.StringToSid(*owner); err != nil {
			return fmt.Errorf("socket owner %q is not a security identifier", *owner)
		}
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	dir := programDir()
	exe, dll := filepath.Join(dir, "snaked.exe"), filepath.Join(dir, "wintun.dll")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	fresh := !sameFile(self, exe)
	if fresh {
		// Copied under other names first, so that an installed helper
		// keeps running when something is wrong with the new files.
		// wintun.dll runs inside the helper, as the system: the copy in
		// this folder, which only administrators can change, is the one
		// that is checked. This program cannot vouch for itself: whoever
		// can swap it could take the check out.
		defer os.Remove(dll + ".new")
		defer os.Remove(exe + ".new")
		if err := copyFile(filepath.Join(filepath.Dir(self), "wintun.dll"), dll+".new"); err != nil {
			return fmt.Errorf("wintun.dll must be next to snaked.exe: %w", err)
		}
		if err := signedBy(dll+".new", wintunSigner); err != nil {
			return fmt.Errorf("wintun.dll is not the one its makers signed: %w", err)
		}
		if err := copyFile(self, exe+".new"); err != nil {
			return err
		}
	}

	// Stop a version that is already installed: its files are in use
	// while it runs.
	old, _ := m.OpenService(serviceName)
	if old != nil {
		defer old.Close()
		if err := stopService(old); err != nil {
			return err
		}
	}

	if fresh {
		for _, f := range []string{dll, exe} {
			if err := replace(f+".new", f); err != nil {
				if old != nil {
					old.Start()
				}
				return err
			}
		}
	}
	if err := secureDir(dataDir()); err != nil {
		if old != nil {
			old.Start()
		}
		return err
	}
	if err := installOpenVPN(self); err != nil {
		// The helper works without it; only the OpenVPN server waits.
		fmt.Fprintln(os.Stderr, "snaked:", err)
	}

	run := []string{"-config", defaultConfig(), "-socket", defaultSocket}
	if *owner != "" {
		run = append(run, "-socket-owner", *owner)
	}
	s := old
	if s != nil {
		c, err := s.Config()
		if err != nil {
			return err
		}
		c.BinaryPathName = windows.ComposeCommandLine(append([]string{exe}, run...))
		c.StartType = mgr.StartAutomatic
		if err := s.UpdateConfig(c); err != nil {
			return err
		}
	} else {
		s, err = m.CreateService(serviceName, exe, mgr.Config{
			DisplayName: serviceDisplay,
			Description: serviceAbout,
			StartType:   mgr.StartAutomatic,
		}, run...)
		if err != nil {
			return fmt.Errorf("create the service: %w", err)
		}
		defer s.Close()
	}
	// Start again after it stopped with an error (at boot the network
	// may not be there yet) or crashed.
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second}}, 60); err != nil {
		return err
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return err
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("start the service: %w", err)
	}
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		c, err := winio.DialPipeContext(ctx, defaultSocket)
		cancel()
		if err == nil {
			c.Close()
			fmt.Println("installed and running")
			return nil
		}
	}
	tail, _ := os.ReadFile(logPath())
	if len(tail) > 2000 {
		tail = tail[len(tail)-2000:]
	}
	return fmt.Errorf("installed, but the helper did not start: %s", strings.TrimSpace(string(tail)))
}

func uninstall([]string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("uninstall needs an administrator")
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(serviceName); err == nil {
		defer s.Close()
		if err := stopService(s); err != nil {
			fmt.Fprintln(os.Stderr, "snaked:", err)
		}
		if err := s.Delete(); err != nil {
			return fmt.Errorf("remove the service: %w", err)
		}
	}
	// Gateway mode's filters and forwarding, if a helper that died
	// left them: no helper starts again to undo them.
	if err := platform.CleanupGateway(); err != nil {
		fmt.Fprintln(os.Stderr, "snaked: gateway mode:", err)
	}
	// The server's firewall rules, if the helper died with them.
	if err := inbound.Set(daemon.ServingRules, nil); err != nil {
		fmt.Fprintln(os.Stderr, "snaked:", err)
	}
	dir := programDir()
	os.Remove(filepath.Join(dir, "snaked.exe"))
	os.Remove(filepath.Join(dir, "wintun.dll"))
	os.Remove(dir)
	// The configuration (with tunnel keys) stays in %ProgramData%\Snake.
	fmt.Println("removed")
	return nil
}

// stopService stops a service and waits until it has stopped.
func stopService(s *mgr.Service) error {
	st, err := s.Query()
	if err != nil {
		return err
	}
	if st.State != svc.Stopped {
		if _, err := s.Control(svc.Stop); err != nil && st.State != svc.StopPending {
			return fmt.Errorf("stop the installed helper: %w", err)
		}
	}
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if st, err = s.Query(); err != nil {
			return err
		}
		if st.State == svc.Stopped {
			return nil
		}
	}
	return errors.New("the installed helper did not stop")
}

// replace renames from to to. A stopped service's process may take a
// moment to end, and its program and DLLs cannot be replaced before.
func replace(from, to string) error {
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		err := os.Rename(from, to)
		if err == nil || time.Now().After(end) {
			return err
		}
	}
}

// adminsOnly: owned by the administrators, and only they and the system
// get in, also to what is made inside.
const adminsOnly = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// secureDir makes sure of a folder only the system and administrators
// can open: the configuration in it holds tunnel keys, and installers
// are run from it. %ProgramData% lets every user make new folders, and
// a folder's owner can always open it up again (WRITE_DAC comes with
// owning it), so one that somebody else made is not used, nor what is
// in it: it is moved aside.
func secureDir(dir string) error {
	sd, err := windows.SecurityDescriptorFromString(adminsOnly)
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	// Made with its permissions, so there is no moment without them.
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	err = windows.CreateDirectory(p, sa)
	if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	open, why := foreign(p)
	if why == nil && !open {
		return nil
	}
	stamp := time.Now().Format(".2006-01-02-150405")
	fresh, aside := dir+stamp+".new", dir+stamp+".old"
	f, err := windows.UTF16PtrFromString(fresh)
	if err != nil {
		return err
	}
	if err := windows.CreateDirectory(f, sa); err != nil { // fails if it is there
		return err
	}
	// Ours, but opened up later, as Explorer does for one who clicks
	// "Continue". Closing it would not be enough: whoever got in may own
	// files in it. So its files are copied, before anything is moved: an
	// install cut short leaves the folder as it was.
	if why == nil {
		if err := copyFiles(dir, fresh); err != nil {
			os.RemoveAll(fresh)
			return fmt.Errorf("copy %s; close programs that have a file in it open, or restart the computer, and try again: %w", dir, err)
		}
	}
	if err := moveDir(dir, aside); err != nil {
		os.RemoveAll(fresh)
		return fmt.Errorf("%s is not safe to use (%v) and cannot be moved; close programs that have a file in it open, or restart the computer, and try again: %w", dir, cmp.Or(why, errOpened), err)
	}
	if err := moveDir(fresh, dir); err != nil {
		if back := moveDir(aside, dir); back != nil {
			return fmt.Errorf("%w; the folder is now %s, its copy %s: %v", err, aside, fresh, back)
		}
		os.RemoveAll(fresh)
		return err
	}
	if why != nil {
		fmt.Fprintf(os.Stderr, "snaked: %s is not used: %v; it is now %s\n", dir, why, aside)
	} else if err := os.RemoveAll(aside); err != nil {
		fmt.Fprintf(os.Stderr, "snaked: %s holds tunnel keys and is open to others; remove it: %v\n", aside, err)
	}
	return nil
}

// moveDir renames a folder. Windows moves none with an open file in it;
// a program that is just ending, or a virus scanner, lets go soon.
func moveDir(from, to string) error {
	err := os.Rename(from, to)
	for end := time.Now().Add(5 * time.Second); err != nil && time.Now().Before(end); err = os.Rename(from, to) {
		time.Sleep(200 * time.Millisecond)
	}
	return err
}

var errOpened = errors.New("others were let in")

// copyFiles copies the folders and files of from into to, which is
// empty. Links are left out, and none leads out of from.
func copyFiles(from, to string) error {
	root, err := os.OpenRoot(from)
	if err != nil {
		return err
	}
	defer root.Close()
	return fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || name == "." {
			return err
		}
		dst := filepath.Join(to, filepath.FromSlash(name))
		if d.IsDir() {
			return os.Mkdir(dst, 0o700)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		in, err := root.Open(name)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, in)
		return errors.Join(err, out.Close())
	})
}

// foreign says why a folder is not one the installer made; nil when it
// is. open: others than the system and administrators were let in since.
func foreign(dir *uint16) (open bool, why error) {
	h, err := windows.CreateFile(dir, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return false, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return false, errors.New("it is a file or a link")
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	admin := func(sid *windows.SID) bool {
		return sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return false, err
	}
	if owner == nil || !admin(owner) {
		return false, errors.New("an ordinary user made it")
	}
	// The installer's takes nothing from %ProgramData%'s permissions. One
	// that does was made elsewhere or by another program, whoever owns it.
	control, _, err := sd.Control()
	if err != nil {
		return false, err
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		return false, errors.New("its permissions are not the installer's")
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return false, err
	}
	if dacl == nil {
		return false, errors.New("everyone may open it")
	}
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return false, err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !admin((*windows.SID)(unsafe.Pointer(&ace.SidStart))) {
			open = true
		}
	}
	return open, nil
}

func sameFile(a, b string) bool {
	sa, err1 := os.Stat(a)
	sb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(sa, sb)
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := to + ".new"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, to)
}

// openvpnFeatures are the parts of OpenVPN's own installer the OpenVPN
// server needs: the program and the two adapter drivers (data channel
// offload for UDP, which also makes an adapter, needs Windows 10 2004;
// TAP-Windows6 for TCP), not its GUI or its service (openvpn-build
// windows-msi/msi.wxs: features OpenVPN, Drivers, Drivers.OvpnDco,
// Drivers.TAPWindows6).
const openvpnFeatures = "OpenVPN,Drivers,Drivers.OvpnDco,Drivers.TAPWindows6"

// openvpnMSIVersion is the OpenVPN the app carries in
// helper\openvpn\OpenVPN.msi, and openvpnMSISHA256 that file's SHA-256
// (hex), when the helper's build sets it (-ldflags -X
// main.openvpnMSISHA256=...). The installer is in the folder this
// program (and wintun.dll) is installed from, so whoever could change
// it could change this program too. Its signature is checked either
// way (any signer Windows trusts).
var (
	openvpnMSIVersion = "2.7.10"
	openvpnMSISHA256  = ""
)

// installOpenVPN runs OpenVPN's own installer, which the app carries in
// helper\openvpn\OpenVPN.msi, when OpenVPN is not installed or is older
// than that one. A first install picks openvpn.exe, its drivers and
// OpenVPN's Interactive Service (openvpnserv.exe, as in any OpenVPN
// install); an upgrade keeps the features the person chose (the
// installer's MajorUpgrade carries them over). Without it the helper
// still runs; only the OpenVPN server says why it cannot start.
func installOpenVPN(self string) error {
	features := "ADDLOCAL=" + openvpnFeatures
	if p, err := ovpnsrv.Find(); err == nil {
		if !older(openvpnVersion(p), openvpnMSIVersion) {
			return nil
		}
		// Upgrade OpenVPN's own install without changing its features,
		// only when it is the one the helper runs: the installer
		// upgrades the registered folder.
		if r := ovpnsrv.Registered(); r != "" {
			rr, err := filepath.EvalSymlinks(r)
			if err != nil || !strings.EqualFold(filepath.Clean(rr), filepath.Clean(p)) {
				return fmt.Errorf("OpenVPN is installed in %s; the helper runs it only from Program Files: install OpenVPN there", filepath.Dir(r))
			}
			features = ""
		}
	} else if r := ovpnsrv.Registered(); r != "" {
		return fmt.Errorf("OpenVPN is installed in %s; the helper runs it only from Program Files: install OpenVPN there", filepath.Dir(r))
	}
	msi := filepath.Join(filepath.Dir(self), "openvpn", "OpenVPN.msi")
	if _, err := os.Stat(msi); err != nil {
		return nil
	}
	// The copy in the administrators-only data folder is the one that
	// is checked and run, so it cannot change in between.
	run := filepath.Join(dataDir(), "OpenVPN.msi")
	if err := copyFile(msi, run); err != nil {
		return fmt.Errorf("OpenVPN's installer: %w", err)
	}
	defer os.Remove(run)
	if openvpnMSISHA256 != "" {
		if err := sameHash(run, openvpnMSISHA256); err != nil {
			return fmt.Errorf("OpenVPN's installer: %w", err)
		}
	}
	if err := signed(run); err != nil {
		return fmt.Errorf("OpenVPN's installer is not signed: %w", err)
	}
	fmt.Println("installing OpenVPN", openvpnMSIVersion, "for the OpenVPN server")
	log := filepath.Join(dataDir(), "openvpn-install.log")
	args := []string{"/i", run, "/qn", "/norestart", "/l*v", log}
	if features != "" {
		args = append(args, features)
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return fmt.Errorf("OpenVPN's installer: %w", err)
	}
	var code int
	for try := 0; ; try++ {
		err := exec.Command(filepath.Join(sys, "msiexec.exe"), args...).Run()
		var ee *exec.ExitError
		switch {
		case err == nil:
			return nil
		case !errors.As(err, &ee):
			return fmt.Errorf("OpenVPN's installer: %w", err)
		}
		code = ee.ExitCode()
		if code != 1618 || try == 5 {
			break
		}
		time.Sleep(10 * time.Second) // another installation is running
	}
	switch code {
	case 3010, 1641:
		return nil // installed; Windows asks for a restart
	case 1618:
		return errors.New("OpenVPN's installer: another installation is running; install the helper again after it ends")
	case 1638:
		return errors.New("OpenVPN's installer: another version of OpenVPN is installed")
	case 1603:
		return fmt.Errorf("OpenVPN's installer failed; see %s", log)
	}
	return fmt.Errorf("OpenVPN's installer ended with code %d; see %s", code, log)
}

// openvpnVersion is the version openvpn --version prints first
// ("OpenVPN 2.6.12 x86_64-w64-mingw32 ..."), or "" when it says none.
func openvpnVersion(bin string) string {
	out, _ := exec.Command(bin, "--version").Output()
	f := strings.Fields(string(out))
	if len(f) < 2 || f[0] != "OpenVPN" {
		return ""
	}
	return f[1]
}

// sameHash: path's SHA-256 is want (hex).
func sameHash(path, want string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, want) {
		return fmt.Errorf("SHA-256 %s, want %s", got, want)
	}
	return nil
}

// wintunSigner is who signs wintun.dll (https://www.wintun.net).
const wintunSigner = "WireGuard LLC"

// signed: Windows trusts path's Authenticode signature
// (WinVerifyTrust).
func signed(path string) error { return signedBy(path, "") }

// signedBy: as signed, and the certificate that signed it is by's (any
// when by is "").
func signedBy(path, by string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	data := &windows.WinTrustData{
		Size:             uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:         windows.WTD_UI_NONE,
		RevocationChecks: windows.WTD_REVOKE_NONE,
		UnionChoice:      windows.WTD_CHOICE_FILE,
		StateAction:      windows.WTD_STATEACTION_VERIFY,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&windows.WinTrustFileInfo{
			Size:     uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})),
			FilePath: p,
		}),
	}
	defer func() {
		data.StateAction = windows.WTD_STATEACTION_CLOSE
		windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	}()
	if err := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data); err != nil {
		return err
	}
	if by == "" {
		return nil
	}
	name, err := signerName(data.StateData)
	if err != nil {
		return err
	}
	if name != by {
		return fmt.Errorf("signed by %q, not %q", name, by)
	}
	return nil
}

var (
	wintrust         = windows.NewLazySystemDLL("wintrust.dll")
	provDataOfState  = wintrust.NewProc("WTHelperProvDataFromStateData")
	provSignerOfData = wintrust.NewProc("WTHelperGetProvSignerFromChain")
	provCertOfSigner = wintrust.NewProc("WTHelperGetProvCertFromChain")
)

// providerCert is the start of wintrust.h's CRYPT_PROVIDER_CERT.
type providerCert struct {
	size uint32
	cert *windows.CertContext
}

// signerName is the name in the certificate that made the signature
// WinVerifyTrust has just checked (state). It is taken from that check,
// not from the certificates in the file: those may hold any others.
func signerName(state windows.Handle) (string, error) {
	for _, p := range []*windows.LazyProc{provDataOfState, provSignerOfData, provCertOfSigner} {
		if err := p.Find(); err != nil {
			return "", err
		}
	}
	data, _, _ := provDataOfState.Call(uintptr(state))
	if data == 0 {
		return "", errors.New("Windows does not say who signed it")
	}
	signer, _, _ := provSignerOfData.Call(data, 0, 0, 0) // the first signer, no countersigner
	if signer == 0 {
		return "", errors.New("Windows does not say who signed it")
	}
	c, _, _ := provCertOfSigner.Call(signer, 0) // 0: the signer's own certificate
	if c == 0 {
		return "", errors.New("Windows does not name the signer's certificate")
	}
	cert := (*(**providerCert)(unsafe.Pointer(&c))).cert // wintrust's memory, until the state is closed
	if cert == nil {
		return "", errors.New("Windows does not name the signer's certificate")
	}
	buf := make([]uint16, 256)
	n := windows.CertGetNameString(cert, windows.CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nil, &buf[0], uint32(len(buf)))
	return windows.UTF16ToString(buf[:n]), nil
}
