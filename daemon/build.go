package daemon

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"sync"
)

// Build identifies the program file this helper runs from: the SHA-256
// of the file, in hex. An app compares it with the helper it carries to
// tell whether the installed helper is the same one ("" when the file
// cannot be read).
//
// It is read once, the first time it is asked for. `snaked install`
// copies the program file byte for byte, so the installed helper and
// the copy inside the app give the same value.
var Build = sync.OnceValue(func() string {
	path, err := os.Executable()
	if err != nil {
		return ""
	}
	return fileSum(path)
})

func fileSum(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}
