package mitm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	caLifetime   = 10 * 365 * 24 * time.Hour
	leafLifetime = 14 * 24 * time.Hour // well under the 825 days Apple accepts for user-installed roots
	leafRenew    = 2 * 24 * time.Hour
	leafBackdate = 24 * time.Hour // the clock may be set back a little
	maxLeaves    = 1024
)

// minClock is the earliest plausible current time. With a clock that is not
// set, no certificate is made: none would be valid yet.
var minClock = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

// CA is this device's certificate authority and the certificates it issued
// (kept in memory only).
type CA struct {
	Cert *x509.Certificate
	DER  []byte
	key  *ecdsa.PrivateKey

	mu      sync.Mutex
	leafKey *ecdsa.PrivateKey // one key for every leaf: generating keys per site buys nothing here
	leaves  map[string]*tls.Certificate
	now     func() time.Time
}

// Info describes the authority for the apps.
type Info struct {
	Subject     string    `json:"subject"`
	Fingerprint string    `json:"fingerprint"` // SHA-256 of the certificate, colon-separated hex
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
}

// Info returns the authority's public details.
func (c *CA) Info() Info {
	sum := sha256.Sum256(c.DER)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var parts []string
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return Info{Subject: c.Cert.Subject.CommonName, Fingerprint: strings.Join(parts, ":"), NotBefore: c.Cert.NotBefore, NotAfter: c.Cert.NotAfter}
}

// PEM returns the certificate in PEM form.
func (c *CA) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.DER})
}

// MobileConfig returns an Apple configuration profile that installs the
// certificate as a root (payload type com.apple.security.root).
func (c *CA) MobileConfig() []byte {
	sum := sha256.Sum256(c.DER)
	id := hex.EncodeToString(sum[:8])
	uuid := func(b []byte) string {
		h := strings.ToUpper(hex.EncodeToString(b[:16]))
		return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
	}
	u1 := sha256.Sum256(append([]byte("payload"), c.DER...))
	u2 := sha256.Sum256(append([]byte("profile"), c.DER...))
	name := xmlEscape(c.Cert.Subject.CommonName)
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadCertificateFileName</key>
			<string>snake-ca.cer</string>
			<key>PayloadContent</key>
			<data>` + base64.StdEncoding.EncodeToString(c.DER) + `</data>
			<key>PayloadDescription</key>
			<string>The certificate authority Snake made on this device</string>
			<key>PayloadDisplayName</key>
			<string>` + name + `</string>
			<key>PayloadIdentifier</key>
			<string>com.github.irisariuan.snake.app.ca.` + id + `.root</string>
			<key>PayloadType</key>
			<string>com.apple.security.root</string>
			<key>PayloadUUID</key>
			<string>` + uuid(u1[:]) + `</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
		</dict>
	</array>
	<key>PayloadDisplayName</key>
	<string>` + name + `</string>
	<key>PayloadDescription</key>
	<string>Lets this device accept the certificates Snake makes for the sites it intercepts. The authority's key stays on this device.</string>
	<key>PayloadIdentifier</key>
	<string>com.github.irisariuan.snake.app.ca.` + id + `</string>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>` + uuid(u2[:]) + `</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>
`)
}

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// LoadCA reads the authority from a file. os.ErrNotExist: there is none.
func LoadCA(path string) (*CA, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var kblk, cblk *pem.Block
	for {
		var k *pem.Block
		if k, b = pem.Decode(b); k == nil {
			break
		}
		switch k.Type {
		case "EC PRIVATE KEY":
			kblk = k
		case "CERTIFICATE":
			cblk = k
		}
	}
	if kblk == nil || cblk == nil {
		return nil, errors.New("the file of the certificate authority is damaged")
	}
	key, err := x509.ParseECPrivateKey(kblk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("the certificate authority's key: %w", err)
	}
	cert, err := x509.ParseCertificate(cblk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("the certificate authority's certificate: %w", err)
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("the certificate authority's key does not fit its certificate")
	}
	return newCA(cert, key)
}

// CreateCA makes a new authority and keeps it in a file that only its owner
// can read, in place of the one there.
func CreateCA(path string, now time.Time) (*CA, error) {
	ca, certPEM, keyPEM, err := generateCA(now)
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

// generateCA makes a new authority in memory.
func generateCA(now time.Time) (ca *CA, certPEM, keyPEM []byte, err error) {
	if now.Before(minClock) {
		return nil, nil, nil, errClock
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, nil, nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, nil, nil, err
	}
	ski := sha256.Sum256(pubDER)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Snake CA " + hex.EncodeToString(ski[:4]), Organization: []string{"Snake"}},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(caLifetime),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          ski[:20],
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, err
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	ca, err = newCA(cert, key)
	return ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), err
}

func newCA(cert *x509.Certificate, key *ecdsa.PrivateKey) (*CA, error) {
	lk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, DER: cert.Raw, key: key, leafKey: lk, leaves: map[string]*tls.Certificate{}, now: time.Now}, nil
}

func randSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

var errClock = errors.New("this device's clock is not set")

// Usable reports whether certificates issued now would be valid: the
// clock is set and inside the authority's lifetime.
func (c *CA) Usable() error {
	now := c.now()
	switch {
	case now.Before(minClock), now.Before(c.Cert.NotBefore):
		return errClock
	case now.After(c.Cert.NotAfter.Add(-leafLifetime)):
		return errors.New("the certificate authority has expired: make a new one")
	}
	return nil
}

// Leaf returns a certificate for one host name, issuing it if needed.
func (c *CA) Leaf(name string) (*tls.Certificate, error) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if l, ok := c.leaves[name]; ok && now.Before(l.Leaf.NotAfter.Add(-leafRenew)) && now.After(l.Leaf.NotBefore) {
		return l, nil
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		DNSNames:              []string{name},
		NotBefore:             now.Add(-leafBackdate),
		NotAfter:              now.Add(leafLifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		AuthorityKeyId:        c.Cert.SubjectKeyId,
	}
	if len(name) <= 64 { // the longest a common name may be
		tmpl.Subject.CommonName = name
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.Cert, &c.leafKey.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if len(c.leaves) >= maxLeaves {
		for k := range c.leaves { // drop an arbitrary quarter
			delete(c.leaves, k)
			if len(c.leaves) < maxLeaves*3/4 {
				break
			}
		}
	}
	tc := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: c.leafKey, Leaf: leaf}
	c.leaves[name] = tc
	return tc, nil
}
