package intercept

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/irisariuan/snake-core/shared/mitm"
)

// CA is this device's certificate authority.
type CA = mitm.CA

// Info describes the authority for the apps.
type Info = mitm.Info

// Ask looks up a site's ECH configuration.
type Ask = mitm.Ask

var errClock = errors.New("this device's clock is not set")

var wording = &mitm.Wording{
	Name: "Snake CA", Organization: "Snake",
	ProfileID:   "com.github.irisariuan.snake.app.ca.",
	Certificate: "The certificate authority Snake made on this device",
	Profile:     "Lets this device accept the certificates Snake makes for the sites it intercepts. The authority's key stays on this device.",
	NoClock:     errClock, TooEarly: errClock,
	Expired: errors.New("the certificate authority has expired: make a new one"),
}

// LoadCA reads the authority from a file. os.ErrNotExist: there is none.
func LoadCA(path string) (*CA, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return mitm.Parse(wording, b, b)
}

// CreateCA makes a new authority and keeps it in a file that only its owner
// can read, in place of the one there.
func CreateCA(path string, now time.Time) (*CA, error) {
	ca, certPEM, keyPEM, err := mitm.Generate(wording, now)
	if err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".snake-*.pem") // mode 0600
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(certPEM, keyPEM...))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		return nil, err
	}
	return ca, nil
}
