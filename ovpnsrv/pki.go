package ovpnsrv

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"strings"
	"time"

	"github.com/irisariuan/snake-core/config"
)

// The server's certificate's common name, which profiles check
// (verify-x509-name).
const serverCN = "snake-openvpn-server"

// Fill makes the keys c lacks: a CA, the server's certificate and the
// tls-crypt key. changed says whether it made any.
func Fill(c *config.OpenVPN) (changed bool, err error) {
	if c.CA == "" || c.CAKey == "" {
		ca, key, err := newCert(nil, nil, "Snake OpenVPN CA", true, false)
		if err != nil {
			return false, err
		}
		c.CA, c.CAKey = ca, key
		c.Cert, c.Key = "", ""
		changed = true
	}
	if c.Cert == "" || c.Key == "" {
		ca, caKey, err := parsePair(c.CA, c.CAKey)
		if err != nil {
			return changed, err
		}
		c.Cert, c.Key, err = newCert(ca, caKey, serverCN, false, true)
		if err != nil {
			return changed, err
		}
		changed = true
	}
	if c.TLSCrypt == "" {
		k, err := newStaticKey()
		if err != nil {
			return changed, err
		}
		c.TLSCrypt, changed = k, true
	}
	return changed, nil
}

// Check checks c's keys go together.
func Check(c *config.OpenVPN) error {
	ca, _, err := parsePair(c.CA, c.CAKey)
	if err != nil {
		return err
	}
	b, _ := pem.Decode([]byte(c.Cert))
	if b == nil {
		return errors.New("openvpn: the server's certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return fmt.Errorf("openvpn: the server's certificate: %w", err)
	}
	if err := cert.CheckSignatureFrom(ca); err != nil {
		return fmt.Errorf("openvpn: the server's certificate is not the CA's: %w", err)
	}
	if _, err := parseKey(c.Key); err != nil {
		return fmt.Errorf("openvpn: the server's key: %w", err)
	}
	if !strings.Contains(c.TLSCrypt, "-----BEGIN OpenVPN Static key V1-----") {
		return errors.New("openvpn: the tls-crypt key is not an OpenVPN static key")
	}
	return nil
}

// AddClient adds a client called name to c and returns its profile, for
// a server reached at host. The profile holds the client's private key,
// which is not kept: it is handed out once.
func AddClient(c *config.OpenVPN, name, host string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("openvpn: the client needs a name")
	}
	host = strings.TrimSpace(host)
	if !goodHost(host) {
		return "", errors.New("openvpn: set the server's host (the name or address devices dial)")
	}
	ca, caKey, err := parsePair(c.CA, c.CAKey)
	if err != nil {
		return "", err
	}
	addr, err := freeAddr(c)
	if err != nil {
		return "", err
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return "", err
	}
	cn := "c" + hex.EncodeToString(id)
	cert, key, err := newCert(ca, caKey, cn, false, false)
	if err != nil {
		return "", err
	}
	c.Clients = append(c.Clients, config.OpenVPNClient{Name: name, CN: cn, Address: addr.String()})
	return Profile(c, host, cert, key), nil
}

// freeAddr is the first address of the network no client has.
func freeAddr(c *config.OpenVPN) (netip.Addr, error) {
	p, err := c.OpenVPNNet()
	if err != nil {
		return netip.Addr{}, err
	}
	used := map[netip.Addr]bool{}
	for _, cl := range c.Clients {
		if a, err := netip.ParseAddr(cl.Address); err == nil {
			used[a] = true
		}
	}
	// The network's own address, the server's, then the clients'; the
	// last (broadcast) is left out.
	for a := p.Addr().Next().Next(); p.Contains(a.Next()); a = a.Next() {
		if !used[a] {
			return a, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("openvpn: no free address left in %s", p)
}

// goodHost: a name or address, nothing openvpn would read as another
// word or option on the client's remote line.
func goodHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, r := range h {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == ':' || r == '_') {
			return false
		}
	}
	// A port is set apart (one colon would be name:port).
	return h[0] != '-' && strings.Count(h, ":") != 1
}

// Profile is a client's .ovpn file.
func Profile(c *config.OpenVPN, host, cert, key string) string {
	port := c.Port
	if port == 0 {
		port = config.DefaultOpenVPNPort
	}
	proto := "udp"
	if c.TCP {
		proto = "tcp-client"
	}
	return fmt.Sprintf(`# Snake OpenVPN profile
client
dev tun
proto %s
remote %s %d
nobind
persist-key
persist-tun
remote-cert-tls server
verify-x509-name %s name
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
tls-version-min 1.2
verb 3
<ca>
%s</ca>
<cert>
%s</cert>
<key>
%s</key>
<tls-crypt>
%s</tls-crypt>
`, proto, host, port, serverCN, ensureNL(c.CA), ensureNL(cert), ensureNL(key), ensureNL(c.TLSCrypt))
}

func ensureNL(s string) string {
	if !strings.HasSuffix(s, "\n") {
		return s + "\n"
	}
	return s
}

func newCert(ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, isCA, server bool) (certPEM, keyPEM string, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return "", "", err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		// Backdated a day: a device whose clock is a little behind
		// still takes it.
		NotBefore: now.Add(-24 * time.Hour),
		NotAfter:  now.AddDate(10, 0, 0),
	}
	switch {
	case isCA:
		tmpl.IsCA, tmpl.BasicConstraintsValid = true, true
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	case server:
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	default:
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	parent, signer := tmpl, key
	if ca != nil {
		parent, signer = ca, caKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		return "", "", err
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})), nil
}

func parsePair(certPEM, keyPEM string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	b, _ := pem.Decode([]byte(certPEM))
	if b == nil {
		return nil, nil, errors.New("openvpn: the CA certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("openvpn: the CA certificate: %w", err)
	}
	key, err := parseKey(keyPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("openvpn: the CA key: %w", err)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, nil, errors.New("openvpn: the CA key is not the CA certificate's")
	}
	return cert, key, nil
}

func parseKey(keyPEM string) (*ecdsa.PrivateKey, error) {
	b, _ := pem.Decode([]byte(keyPEM))
	if b == nil {
		return nil, errors.New("not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an ECDSA key")
	}
	return ek, nil
}

// newStaticKey is a 2048-bit OpenVPN static key file (two keys, as
// openvpn --genkey tls-crypt writes: crypto.c write_key_file, 16 bytes
// a line in hex).
func newStaticKey() (string, error) {
	k := make([]byte, 256)
	if _, err := rand.Read(k); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\n")
	for i := 0; i < len(k); i += 16 {
		b.WriteString(hex.EncodeToString(k[i:i+16]) + "\n")
	}
	b.WriteString("-----END OpenVPN Static key V1-----\n")
	return b.String(), nil
}
