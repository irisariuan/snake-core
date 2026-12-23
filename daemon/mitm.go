package daemon

import (
	"bytes"
	"encoding/json"
	"net/http"
	"path/filepath"
	"runtime"

	"github.com/irisariuan/snake-core/config"
	"github.com/irisariuan/snake-core/mitm"
)

// HTTPS interception (config.MITM, package mitm).
//
// API, for the apps here and for those that manage this computer:
//
//	GET    /v1/mitm         -> mitm.Status
//	GET    /v1/mitm/ca      -> {"info","der","profile","probe","probe_name"}; 404: there is none
//
// and for the apps here only, as is changing its settings (setsMITM):
//
//	POST   /v1/mitm/ca      makes a new one -> the same
//	DELETE /v1/mitm/passed  asks the apps that refused the certificate
//	                        again -> mitm.Status
//
// The authority is made when interception is first switched on. Its key
// stays in a file of this device and is in no answer.

// MITMCA is what an app needs to have the device trust the authority.
type MITMCA struct {
	Info mitm.Info `json:"info"`
	// DER is the certificate (base64), Profile the same as a
	// configuration profile for Apple's systems.
	DER     []byte `json:"der"`
	Profile string `json:"profile"`
	// Probe is a certificate for ProbeName by the authority, as a site's
	// would be, without its key: asked whether it is good, the system says
	// whether it trusts the authority.
	Probe     []byte `json:"probe"`
	ProbeName string `json:"probe_name"`
}

// mitmProbe is a name that no site has (RFC 6761, 6.4).
const mitmProbe = "snake-check.invalid"

type mitmAPI interface {
	mitmProxy() *mitm.Proxy
}

// phoneMITMConns: a phone gives a VPN little memory, and each intercepted
// connection takes its buffers and two TLS sessions.
const phoneMITMConns = 64

func newMITM(path string) *mitm.Proxy {
	m := &mitm.Proxy{Path: filepath.Join(filepath.Dir(path), "mitm-ca.pem")}
	if runtime.GOOS == "ios" || runtime.GOOS == "android" {
		m.MaxConns = phoneMITMConns
	}
	return m
}

// setMITM has the running helper intercept as cfg says.
func (d *Daemon) setMITM(cfg *config.Config) {
	if d.mitm == nil {
		return
	}
	had := d.mitm.CA() != nil
	if err := d.mitm.Configure(cfg.MITM); err != nil {
		d.logf("HTTPS interception: %v", err)
	} else if !had && cfg.MITM.On {
		d.logf("HTTPS interception is on, with the certificate authority %s", d.mitm.CA().Info().Subject)
	}
}

func (d *Daemon) mitmProxy() *mitm.Proxy { return d.mitm }

// mitmProxy is made for each call: a helper that ran since may have made
// another authority.
func (o *Offline) mitmProxy() *mitm.Proxy {
	m := newMITM(o.path)
	m.Configure(o.Config().MITM) // an error is in its status
	return m
}

func mitmRoutes(mux *http.ServeMux, d mitmAPI) {
	status := func(w http.ResponseWriter, m *mitm.Proxy) { writeJSON(w, m.Status()) }
	authority := func(w http.ResponseWriter, ca *mitm.CA) {
		leaf, err := ca.Leaf(mitmProbe)
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, MITMCA{Info: ca.Info(), DER: ca.DER, Profile: string(ca.MobileConfig()), Probe: leaf.Certificate[0], ProbeName: mitmProbe})
	}
	mux.HandleFunc("GET /v1/mitm", func(w http.ResponseWriter, r *http.Request) { status(w, d.mitmProxy()) })
	mux.HandleFunc("GET /v1/mitm/ca", func(w http.ResponseWriter, r *http.Request) {
		ca := d.mitmProxy().CA()
		if ca == nil {
			fail(w, http.StatusNotFound, "there is no certificate authority: switch HTTPS interception on first")
			return
		}
		authority(w, ca)
	})
	mux.HandleFunc("POST /v1/mitm/ca", func(w http.ResponseWriter, r *http.Request) {
		ca, err := d.mitmProxy().NewCA()
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		authority(w, ca)
	})
	mux.HandleFunc("DELETE /v1/mitm/passed", func(w http.ResponseWriter, r *http.Request) {
		m := d.mitmProxy()
		m.Forget()
		status(w, m)
	})
}

// setsMITM reports whether settings change those of HTTPS interception: it
// is only set on the computer itself.
func setsMITM(was, now *config.Config) bool {
	a, _ := json.Marshal(was.MITM)
	b, _ := json.Marshal(now.MITM)
	return !bytes.Equal(a, b)
}
