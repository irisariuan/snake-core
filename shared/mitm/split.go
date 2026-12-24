package mitm

// ECH seen from both sides (RFC 9849): a key of Snake's own that an app hides
// a site's name with, opening the app's hello, and hiding it again with the
// site's real key without having a part in the TLS connection inside
// (Reseal).

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"net"
	"slices"
	"strings"

	"golang.org/x/crypto/cryptobyte"

	"github.com/irisariuan/snake-core/shared/sni"
)

// TLS extension numbers. ech_outer_extensions stands in the inner hello for
// extensions that are the same outside.
const (
	extSNI       = 0
	extEarlyData = 42
	extOuter     = 0xfd00
	extECH       = 0xfe0d
)

const (
	recordAlert     = 21
	recordCCS       = 20
	recordHandshake = 22
	msgClientHello  = 1
	msgServerHello  = 2
	msgHash         = 254
	// maxMessage bounds a hello, so that one put together from two others
	// still fits its fields. Those with post-quantum keys take 2 to 4 KB.
	maxMessage = 1 << 14
)

// OwnKey is a key of Snake's own for the connections that say an outer name.
type OwnKey struct {
	cfg []byte
	id  byte
	key *ecdh.PrivateKey
}

<<<<<<< HEAD
// NewOwnKey makes one. Its id is none that the site uses.
func NewOwnKey(f *Front) (*OwnKey, error) {
	var id [1]byte
	for {
		if _, err := rand.Read(id[:]); err != nil {
			return nil, err
		}
		if !f.Has(id[0]) {
			break
=======
// NewOwnKey makes one for a name. Its id is none that the site uses (f, nil:
// it is not known to use any).
func NewOwnKey(name string, f *Front) (*OwnKey, error) {
	var from [1]byte
	if _, err := rand.Read(from[:]); err != nil {
		return nil, err
	}
	id := from[0]
	for f != nil && f.Has(id) {
		if id++; id == from[0] {
			return nil, errKeys // it uses all
>>>>>>> claude/project-thread-d9ltms-ownkey
		}
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
<<<<<<< HEAD
	cfg, err := newConfig(id[0], key.PublicKey().Bytes(), f.Name)
	return &OwnKey{cfg, id[0], key}, err
=======
	cfg, err := newConfig(id, key.PublicKey().Bytes(), name)
	return &OwnKey{cfg, id, key}, err
>>>>>>> claude/project-thread-d9ltms-ownkey
}

// ID is the key's id.
func (o *OwnKey) ID() byte { return o.id }

// TLS is the key for the server that answers the app. Turned down, an app
// tries again with this one.
func (o *OwnKey) TLS() []tls.EncryptedClientHelloKey {
	return []tls.EncryptedClientHelloKey{{Config: o.cfg, PrivateKey: o.key.Bytes(), SendAsRetry: true}}
}

// Front is what a server told about an outer name: that sites are hidden
// behind it, and their real keys.
type Front struct {
	Name string
	List []byte // the ECHConfigList
	cfgs []echConfig
}

// Has reports whether one of the keys has the id that a hello names. A
// made-up extension has it by chance only.
func (f *Front) Has(id byte) bool {
	return slices.ContainsFunc(f.cfgs, func(c echConfig) bool { return c.id == id })
}

// Probe asks the server behind conn whether name, which an app's hello said,
// is the outer name of others. It offers a key made up for the name: a server
// that does ECH turns that down and sends its own, and its certificate
// vouches for them. Nobody is asked about a name, and none is sent that was
// not in the app's hello. nil without an error: name is a site's own.
func Probe(ctx context.Context, conn net.Conn, name string, roots *x509.CertPool) (*Front, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	cfg, err := newConfig(0, key.PublicKey().Bytes(), name)
	if err != nil {
		return nil, err
	}
	err = tls.Client(conn, &tls.Config{ServerName: "invalid.invalid", RootCAs: roots, MinVersion: tls.VersionTLS13, EncryptedClientHelloConfigList: listOf(cfg)}).HandshakeContext(ctx)
	var rej *tls.ECHRejectionError
	if !errors.As(err, &rej) {
		if err == nil {
			err = errors.New("the server took a made-up key")
		}
		return nil, err
	}
	if len(rej.RetryConfigList) == 0 {
		return nil, nil
	}
	return newFront(name, rej.RetryConfigList)
}

// newFront: nil if none of the configurations is for name, as a site hidden
// behind another name has.
func newFront(name string, list []byte) (*Front, error) {
	f := &Front{Name: name, List: list}
	all, err := parseList(list)
	if err != nil {
		return nil, err
	}
	for _, c := range all {
		if strings.EqualFold(c.publicName, name) {
			f.cfgs = append(f.cfgs, c)
		}
	}
	if len(f.cfgs) == 0 {
		return nil, nil
	}
	if _, err := newSealer(f.cfgs); err != nil {
		return nil, err
	}
	if !usable(list) {
		return nil, errKeys
	}
	return f, nil
}

// Hidden is an app's ClientHello with the ECH extension.
type Hidden struct {
	ID byte // of the key it was made with
	// Early: data came with it, which only the site itself can answer.
	Early bool
	// Rest is the connection behind the hello, which is Size bytes long.
	Rest net.Conn
	Size int
	msg  []byte
	h    *hello
}

// ReadHidden reads the hello at the start of c. It gives c back with nothing
// of it missing; h is nil if there is none with the extension of an outer
// hello.
func ReadHidden(c net.Conn) (h *Hidden, _ net.Conn) {
	var raw bytes.Buffer
	msg, err := (&records{r: io.TeeReader(c, &raw)}).message()
	rest, size := c, raw.Len()
	c = &again{Conn: c, r: io.MultiReader(&raw, c)}
	if err != nil || msg[0] != msgClientHello {
		return nil, c
	}
	p, err := parseHello(msg[4:])
	if err != nil {
		return nil, c
	}
	e := p.outerECH()
	if e == nil {
		return nil, c
	}
	return &Hidden{ID: e.id, Early: p.has(extEarlyData), Rest: rest, Size: size, msg: msg, h: p}, c
}

// Open tells what is inside a hello made with the key.
func (o *OwnKey) Open(h *Hidden) (sni.Hello, error) {
	in, err := new(opener).open(o, h.msg[4:])
	if err != nil {
		return sni.Hello{}, err
	}
<<<<<<< HEAD
	return sni.ParseHello(record(message(msgClientHello, in.body(in.sid)), 1))
=======
	msg, err := in.message()
	if err != nil {
		return sni.Hello{}, err
	}
	return sni.ParseHello(record(msg, 1))
>>>>>>> claude/project-thread-d9ltms-ownkey
}

// again is a connection whose start was read already.
type again struct {
	net.Conn
	r io.Reader
}

func (a *again) Read(b []byte) (int, error) { return a.r.Read(b) }

func (a *again) CloseWrite() error {
	if c, ok := a.Conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return a.Conn.Close()
}

// ErrRejected: the site no longer has the key that a hello was hidden with.
// Nothing was sent to the app.
var ErrRejected = errors.New("the site turned its ECH key down")

<<<<<<< HEAD
=======
// ErrRejectedLate is the same when the app has had a part of the site's
// answer already: it has to begin again.
var ErrRejectedLate = errors.New("the site turned its ECH key down on the second hello")

>>>>>>> claude/project-thread-d9ltms-ownkey
// Reseal hides the name in an app's hello, made with Snake's own key, again
// with a real key of the site, and sends it on. The TLS connection inside
// stays between the app and the site. app begins behind that hello. It returns once the site has answered
// it: then the rest is to be relayed as it is.
func Reseal(app, site net.Conn, own *OwnKey, h *Hidden, f *Front) error {
	op := &opener{}
	in, err := op.open(own, h.msg[4:])
	if err != nil {
		return err
	}
	s, err := newSealer(f.cfgs)
	if err != nil {
		return err
	}
	body, err := s.seal(h.h, in, false)
	if err != nil {
		return err
	}
	if _, err := site.Write(record(message(msgClientHello, body), 1)); err != nil {
		return err
	}
<<<<<<< HEAD
	first := message(msgClientHello, in.body(in.sid))
=======
	first, err := in.message()
	if err != nil {
		return err
	}
>>>>>>> claude/project-thread-d9ltms-ownkey
	fromSite := &records{r: site, keep: true}
	sh, err := fromSite.message()
	if err != nil {
		return err
	}
	if !isRetry(sh) {
		if ok, err := accepted(sh, first, nil, nil); err != nil || !ok {
			return errors.Join(err, ErrRejected)
		}
		_, err = app.Write(fromSite.raw)
		return err
	}
	// HelloRetryRequest: the app says hello once more, with other key shares.
<<<<<<< HEAD
=======
	if ok, err := acceptedRetry(sh, first); err != nil || !ok {
		return errors.Join(err, ErrRejected)
	}
>>>>>>> claude/project-thread-d9ltms-ownkey
	if _, err := app.Write(fromSite.raw); err != nil {
		return err
	}
	// Data that came with the first one is thrown away by the site.
	msg, err := (&records{r: app, other: site}).message()
	if err != nil {
		return err
	}
	if msg[0] != msgClientHello {
		return errBad
	}
	outer, err := parseHello(msg[4:])
	if err != nil {
		return err
	}
	in2, err := op.open(own, msg[4:])
	if err != nil {
		return err
	}
	if body, err = s.seal(outer, in2, true); err != nil {
		return err
	}
	if _, err := site.Write(record(message(msgClientHello, body), 3)); err != nil {
		return err
	}
	fromSite.raw = nil
	sh2, err := fromSite.message()
	if err != nil {
		return err
	}
<<<<<<< HEAD
	// Too late to begin again: the app sees the end of the connection.
	if ok, err := accepted(sh2, first, sh, message(msgClientHello, in2.body(in2.sid))); err != nil || !ok {
		return errors.Join(err, errors.New("the site turned its ECH key down on the second hello"))
=======
	second, err := in2.message()
	if err != nil {
		return err
	}
	if ok, err := accepted(sh2, first, sh, second); err != nil || !ok {
		return errors.Join(err, ErrRejectedLate)
>>>>>>> claude/project-thread-d9ltms-ownkey
	}
	_, err = app.Write(fromSite.raw)
	return err
}

// records reads handshake messages out of TLS records.
type records struct {
	r    io.Reader
	keep bool
	raw  []byte // with keep: all that was read
	// other takes the records in between that are no handshake (nil: only
	// the one that says nothing, change_cipher_spec, may be there).
	other io.Writer
}

// message returns the next message. What follows it in its last record is
// only in raw.
func (r *records) message() ([]byte, error) {
	var m []byte
<<<<<<< HEAD
	for {
=======
	for between := 0; ; {
>>>>>>> claude/project-thread-d9ltms-ownkey
		var hd [5]byte
		if _, err := io.ReadFull(r.r, hd[:]); err != nil {
			return nil, err
		}
		n := int(binary.BigEndian.Uint16(hd[3:]))
<<<<<<< HEAD
		if n > 16384+256 || hd[1] != 3 {
=======
		if n == 0 || n > 16384+256 || hd[1] != 3 {
			return nil, errBad
		}
		if hd[0] == recordCCS && n != 1 {
>>>>>>> claude/project-thread-d9ltms-ownkey
			return nil, errBad
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(r.r, b); err != nil {
			return nil, err
		}
		if r.keep {
			r.raw = append(append(r.raw, hd[:]...), b...)
		}
		if hd[0] != recordHandshake {
			switch {
<<<<<<< HEAD
=======
			case r.other == nil && between == 2: // one belongs there
				return nil, errBad
>>>>>>> claude/project-thread-d9ltms-ownkey
			case len(m) > 0 || hd[0] == recordAlert || hd[0] != recordCCS && r.other == nil:
				return nil, errBad
			case r.other != nil:
				if _, err := r.other.Write(append(hd[:], b...)); err != nil {
					return nil, err
				}
			}
<<<<<<< HEAD
=======
			between++
>>>>>>> claude/project-thread-d9ltms-ownkey
			continue
		}
		if m = append(m, b...); len(m) > maxMessage {
			return nil, errBad
		}
		if len(m) >= 4 {
			if n := 4 + (int(m[1])<<16 | int(m[2])<<8 | int(m[3])); len(m) >= n {
				return m[:n], nil
			}
		}
	}
}

var errKeys = errors.New("the site's ECH keys are of a kind that Snake does not know")

var errBad = errors.New("not a TLS hello that Snake can read")

type echConfig struct {
	raw        []byte // with version and length
	id         byte
	kem        uint16
	pub        []byte
	suites     [][2]uint16
	maxName    byte
	publicName string
}

func parseList(list []byte) (out []echConfig, err error) {
	s := cryptobyte.String(list)
	var all cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&all) {
		return nil, errBad
	}
	for !all.Empty() {
		start := all
		var ver uint16
		var body, pub, su, pn, ex cryptobyte.String
		var c echConfig
		if !all.ReadUint16(&ver) || !all.ReadUint16LengthPrefixed(&body) {
			return nil, errBad
		}
		c.raw = start[:len(start)-len(all)]
		if ver != extECH {
			continue
		}
		if !body.ReadUint8(&c.id) || !body.ReadUint16(&c.kem) || !body.ReadUint16LengthPrefixed(&pub) || !body.ReadUint16LengthPrefixed(&su) ||
			!body.ReadUint8(&c.maxName) || !body.ReadUint8LengthPrefixed(&pn) || !body.ReadUint16LengthPrefixed(&ex) {
			return nil, errBad
		}
		c.pub, c.publicName = pub, string(pn)
		for !su.Empty() {
			var a, b uint16
			if !su.ReadUint16(&a) || !su.ReadUint16(&b) {
				return nil, errBad
			}
			c.suites = append(c.suites, [2]uint16{a, b})
		}
<<<<<<< HEAD
		out = append(out, c)
=======
		skip := false
		for !ex.Empty() {
			var t uint16
			var d cryptobyte.String
			if !ex.ReadUint16(&t) || !ex.ReadUint16LengthPrefixed(&d) {
				return nil, errBad
			}
			skip = skip || t&0x8000 != 0 // one that has to be understood
		}
		if !skip {
			out = append(out, c)
		}
>>>>>>> claude/project-thread-d9ltms-ownkey
	}
	return out, nil
}

// newConfig is the ECHConfig of an X25519 key.
func newConfig(id byte, pub []byte, publicName string) ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint16(extECH)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(id)
		b.AddUint16(0x20) // DHKEM(X25519, HKDF-SHA256)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(pub) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, aead := range []uint16{1, 3} { // AES-128-GCM, ChaCha20Poly1305
				b.AddUint16(1) // HKDF-SHA256
				b.AddUint16(aead)
			}
		})
		b.AddUint8(64) // maximum_name_length
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(publicName)) })
		b.AddUint16(0)
	})
	return b.Bytes()
}

func listOf(cfgs ...[]byte) []byte {
	var b cryptobyte.Builder
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		for _, c := range cfgs {
			b.AddBytes(c)
		}
	})
	return b.BytesOrPanic()
}

type ext struct {
	typ  uint16
	data []byte
}

// hello is a ClientHello taken apart. body has no handshake header.
type hello struct {
	head []byte // version and random
	sid  []byte
	mid  []byte // cipher suites and compression, with lengths
	exts []ext
}

// parseHello: the inner one has only zeros behind it, any other nothing.
func parseHello(body []byte) (*hello, error) {
	s := cryptobyte.String(body)
	var h hello
	var sid, cs, cm, ex cryptobyte.String
	if !s.ReadBytes(&h.head, 34) || !s.ReadUint8LengthPrefixed(&sid) {
		return nil, errBad
	}
	at := s
	if !s.ReadUint16LengthPrefixed(&cs) || !s.ReadUint8LengthPrefixed(&cm) {
		return nil, errBad
	}
	h.sid, h.mid = sid, at[:len(at)-len(s)]
	if !s.ReadUint16LengthPrefixed(&ex) {
		return nil, errBad
	}
<<<<<<< HEAD
=======
	seen := map[uint16]bool{}
>>>>>>> claude/project-thread-d9ltms-ownkey
	for !ex.Empty() {
		var e ext
		var d cryptobyte.String
		if !ex.ReadUint16(&e.typ) || !ex.ReadUint16LengthPrefixed(&d) {
			return nil, errBad
		}
<<<<<<< HEAD
=======
		if seen[e.typ] {
			return nil, errBad
		}
		seen[e.typ] = true
>>>>>>> claude/project-thread-d9ltms-ownkey
		e.data = d
		h.exts = append(h.exts, e)
	}
	if len(bytes.Trim(s, "\x00")) > 0 {
		return nil, errBad
	}
	return &h, nil
}

<<<<<<< HEAD
func (h *hello) body(sid []byte) []byte {
=======
// message is the whole ClientHello.
func (h *hello) message() ([]byte, error) {
	b, err := h.body(h.sid)
	return message(msgClientHello, b), err
}

func (h *hello) body(sid []byte) ([]byte, error) {
>>>>>>> claude/project-thread-d9ltms-ownkey
	var b cryptobyte.Builder
	b.AddBytes(h.head)
	b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(sid) })
	b.AddBytes(h.mid)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		for _, e := range h.exts {
			b.AddUint16(e.typ)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(e.data) })
		}
	})
<<<<<<< HEAD
	return b.BytesOrPanic()
=======
	return b.Bytes()
>>>>>>> claude/project-thread-d9ltms-ownkey
}

func (h *hello) ext(t uint16) []byte {
	for _, e := range h.exts {
		if e.typ == t {
			return e.data
		}
	}
	return nil
}

func (h *hello) has(t uint16) bool {
	return slices.ContainsFunc(h.exts, func(e ext) bool { return e.typ == t })
}

func (h *hello) name() string {
	s := cryptobyte.String(h.ext(extSNI))
	var l, n cryptobyte.String
	var t uint8
	if s.ReadUint16LengthPrefixed(&l) && l.ReadUint8(&t) && l.ReadUint16LengthPrefixed(&n) {
		return string(n)
	}
	return ""
}

// outerECH is the extension as the client sends it outside.
type outerECH struct {
	kdf, aead    uint16
	id           byte
	enc, payload []byte
}

func (h *hello) outerECH() *outerECH {
	s := cryptobyte.String(h.ext(extECH))
	var t uint8
	var o outerECH
	var enc, pl cryptobyte.String
	if !s.ReadUint8(&t) || t != 0 || !s.ReadUint16(&o.kdf) || !s.ReadUint16(&o.aead) || !s.ReadUint8(&o.id) ||
		!s.ReadUint16LengthPrefixed(&enc) || !s.ReadUint16LengthPrefixed(&pl) {
		return nil
	}
	o.enc, o.payload = enc, pl
	return &o
}

// opener opens the hellos of one connection (two after a HelloRetryRequest).
type opener struct{ r *hpke.Recipient }

func (o *opener) open(own *OwnKey, body []byte) (*hello, error) {
	h, err := parseHello(body)
	if err != nil {
		return nil, err
	}
	e := h.outerECH()
	if e == nil || e.id != own.id || len(e.payload) == 0 {
		return nil, errBad
	}
	if o.r == nil {
		kdf, err := hpke.NewKDF(e.kdf)
		if err != nil {
			return nil, err
		}
		aead, err := hpke.NewAEAD(e.aead)
		if err != nil {
			return nil, err
		}
		k, err := hpke.NewDHKEMPrivateKey(own.key)
		if err != nil {
			return nil, err
		}
		if o.r, err = hpke.NewRecipient(e.enc, k, kdf, aead, append([]byte("tls ech\x00"), own.cfg...)); err != nil {
			return nil, err
		}
	}
	// What is signed is the hello with zeros in place of the payload.
	aad := bytes.Clone(body)
	at := bytes.Index(aad, e.payload)
	clear(aad[at : at+len(e.payload)])
	pt, err := o.r.Open(aad, e.payload)
	if err != nil {
		return nil, err
	}
	in, err := parseHello(pt)
	if err != nil {
		return nil, err
	}
	if len(in.sid) > 0 || !bytes.Equal(in.ext(extECH), []byte{1}) {
		return nil, errBad // says itself that it is the inner one
	}
	var full []ext
	replaced := false
	for _, x := range in.exts {
		if x.typ != extOuter {
			full = append(full, x)
			continue
		}
		s := cryptobyte.String(x.data)
		var l cryptobyte.String
		if replaced || !s.ReadUint8LengthPrefixed(&l) || !s.Empty() || l.Empty() {
			return nil, errBad
		}
		replaced = true
		for i := 0; !l.Empty(); i++ { // in the order that they have outside
			var t uint16
			if !l.ReadUint16(&t) || t == extECH {
				return nil, errBad
			}
			for i < len(h.exts) && h.exts[i].typ != t {
				i++
			}
			if i == len(h.exts) {
				return nil, errBad
			}
			full = append(full, h.exts[i])
		}
	}
	in.exts, in.sid = full, h.sid
	return in, nil
}

// sealer makes the hellos for the site.
type sealer struct {
	c   echConfig
	enc []byte
	s   *hpke.Sender
}

// newSealer takes the first configuration that it can.
func newSealer(cfgs []echConfig) (*sealer, error) {
	for _, c := range cfgs {
		kem, err := hpke.NewKEM(c.kem)
		if err != nil {
			continue
		}
		pub, err := kem.NewPublicKey(c.pub)
		if err != nil {
			continue
		}
		for _, su := range c.suites {
			kdf, err1 := hpke.NewKDF(su[0])
			aead, err2 := hpke.NewAEAD(su[1])
			if err1 != nil || err2 != nil || su[1] == 0xffff { // for exports only
				continue
			}
			enc, s, err := hpke.NewSender(pub, kdf, aead, append([]byte("tls ech\x00"), c.raw...))
			if err != nil {
				return nil, err
			}
			c.suites = [][2]uint16{su}
			return &sealer{c, enc, s}, nil
		}
	}
	return nil, errKeys
}

func sniData(name string) []byte {
	var b cryptobyte.Builder
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(0)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(name)) })
	})
	return b.BytesOrPanic()
}

// seal puts inner into outer, the client's own outer hello, in place of what
// it carried. Nothing of the inner one shows.
func (s *sealer) seal(outer, inner *hello, second bool) ([]byte, error) {
	// EncodedClientHelloInner: no session id, padded.
<<<<<<< HEAD
	pt := inner.body(nil)
=======
	pt, err := inner.body(nil)
	if err != nil {
		return nil, err
	}
>>>>>>> claude/project-thread-d9ltms-ownkey
	pad := 0
	if n := len(inner.name()); n < int(s.c.maxName) {
		pad = int(s.c.maxName) - n
	}
	pt = append(pt, make([]byte, pad)...)
	pt = append(pt, make([]byte, 31-(len(pt)-1)%32)...)
<<<<<<< HEAD
	mk := func(payload []byte) []byte {
=======
	mk := func(payload []byte) ([]byte, error) {
>>>>>>> claude/project-thread-d9ltms-ownkey
		var b cryptobyte.Builder
		b.AddUint8(0)
		b.AddUint16(s.c.suites[0][0])
		b.AddUint16(s.c.suites[0][1])
		b.AddUint8(s.c.id)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			if !second {
				b.AddBytes(s.enc)
			}
		})
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(payload) })
<<<<<<< HEAD
		return b.BytesOrPanic()
	}
	out := *outer
	build := func(payload []byte) []byte {
=======
		return b.Bytes()
	}
	out := *outer
	build := func(payload []byte) ([]byte, error) {
>>>>>>> claude/project-thread-d9ltms-ownkey
		out.exts = nil
		for _, e := range outer.exts {
			switch e.typ {
			case extECH:
<<<<<<< HEAD
				e.data = mk(payload)
=======
				var err error
				if e.data, err = mk(payload); err != nil {
					return nil, err
				}
>>>>>>> claude/project-thread-d9ltms-ownkey
			case extSNI:
				e.data = sniData(s.c.publicName)
			}
			out.exts = append(out.exts, e)
		}
		return out.body(outer.sid)
	}
<<<<<<< HEAD
	aad := build(make([]byte, len(pt)+16))
=======
	aad, err := build(make([]byte, len(pt)+16)) // all AEADs here add 16 bytes
	if err != nil {
		return nil, err
	}
>>>>>>> claude/project-thread-d9ltms-ownkey
	ct, err := s.s.Seal(aad, pt)
	if err != nil {
		return nil, err
	}
<<<<<<< HEAD
	return build(ct), nil
=======
	return build(ct)
>>>>>>> claude/project-thread-d9ltms-ownkey
}

func message(typ byte, body []byte) []byte {
	return append([]byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
}

// record puts a message into records. minor: 1 for the first hello, 3 after.
func record(m []byte, minor byte) []byte {
	var out []byte
	for len(m) > 0 {
		n := min(len(m), 16384)
		out = append(out, 22, 3, minor, byte(n>>8), byte(n))
		out = append(out, m[:n]...)
		m = m[n:]
	}
	return out
}

// retryRandom is the random of a ServerHello that is a HelloRetryRequest
// (RFC 8446, 4.1.3).
var retryRandom = sha256.Sum256([]byte("HelloRetryRequest"))

func isRetry(sh []byte) bool {
	return len(sh) >= 38 && sh[0] == msgServerHello && bytes.Equal(sh[6:38], retryRandom[:])
}

// accepted reports whether a ServerHello says that the site used the inner
// hello (RFC 9849, 7.2). Who made that one can tell, by its random. All are
// whole messages; after a HelloRetryRequest, hrr is that and second the inner
// hello that followed.
func accepted(sh, first, hrr, second []byte) (bool, error) {
<<<<<<< HEAD
	s := cryptobyte.String(sh)
	var random []byte
	var sid cryptobyte.String
	var suite uint16
	if len(sh) == 0 || sh[0] != msgServerHello || !s.Skip(6) || !s.ReadBytes(&random, 32) || !s.ReadUint8LengthPrefixed(&sid) || !s.ReadUint16(&suite) {
		return false, errBad
	}
	newHash := func() hash.Hash { return sha256.New() }
	if suite == tls.TLS_AES_256_GCM_SHA384 {
		newHash = func() hash.Hash { return sha512.New384() }
=======
	newHash, _, err := readServerHello(sh)
	if err != nil {
		return false, err
>>>>>>> claude/project-thread-d9ltms-ownkey
	}
	t := newHash()
	if hrr == nil {
		t.Write(first)
	} else {
<<<<<<< HEAD
		a := newHash()
		a.Write(first)
		t.Write(message(msgHash, a.Sum(nil)))
		t.Write(hrr)
		t.Write(second)
	}
	conf := bytes.Clone(sh)
	clear(conf[30:38]) // the last 8 bytes of the random
	t.Write(conf)
	last := first
	if hrr != nil {
		last = second
	}
	prk, err := hkdf.Extract(newHash, last[6:38], nil)
	if err != nil {
		return false, err
	}
	const label = "tls13 ech accept confirmation"
	info := []byte{0, 8, byte(len(label))}
	info = append(append(info, label...), byte(t.Size()))
=======
		t.Write(message(msgHash, sum(newHash, first)))
		t.Write(hrr)
		t.Write(second)
	}
	// The last 8 bytes of the random are the answer.
	return confirms(newHash, t, sh, 30, first, "ech accept confirmation")
}

// acceptedRetry is accepted for a HelloRetryRequest (RFC 9849, 7.2.1).
func acceptedRetry(hrr, first []byte) (bool, error) {
	newHash, exts, err := readServerHello(hrr)
	if err != nil {
		return false, err
	}
	for at := len(hrr) - len(exts); !exts.Empty(); at = len(hrr) - len(exts) {
		var typ uint16
		var d cryptobyte.String
		if !exts.ReadUint16(&typ) || !exts.ReadUint16LengthPrefixed(&d) {
			return false, errBad
		}
		if typ == extECH && len(d) == 8 {
			t := newHash()
			t.Write(message(msgHash, sum(newHash, first)))
			return confirms(newHash, t, hrr, at+4, first, "hrr ech accept confirmation")
		}
	}
	return false, nil
}

// readServerHello returns the hash of its cipher suite and its extensions,
// which are the end of the message.
func readServerHello(sh []byte) (newHash func() hash.Hash, exts cryptobyte.String, err error) {
	s := cryptobyte.String(sh)
	var sid cryptobyte.String
	var suite uint16
	if len(sh) == 0 || sh[0] != msgServerHello || !s.Skip(4+2+32) || !s.ReadUint8LengthPrefixed(&sid) || !s.ReadUint16(&suite) ||
		!s.Skip(1) || !s.ReadUint16LengthPrefixed(&exts) || !s.Empty() {
		return nil, nil, errBad
	}
	if suite == tls.TLS_AES_256_GCM_SHA384 {
		return func() hash.Hash { return sha512.New384() }, exts, nil
	}
	return func() hash.Hash { return sha256.New() }, exts, nil
}

func sum(newHash func() hash.Hash, b []byte) []byte {
	h := newHash()
	h.Write(b)
	return h.Sum(nil)
}

// confirms compares the 8 bytes of msg from at on with what they are if the
// site used the inner hello first. t has what came before msg.
func confirms(newHash func() hash.Hash, t hash.Hash, msg []byte, at int, first []byte, label string) (bool, error) {
	conf := bytes.Clone(msg)
	clear(conf[at : at+8])
	t.Write(conf)
	prk, err := hkdf.Extract(newHash, first[6:38], nil)
	if err != nil {
		return false, err
	}
	label = "tls13 " + label
	info := append([]byte{0, 8, byte(len(label))}, label...)
	info = append(info, byte(t.Size()))
>>>>>>> claude/project-thread-d9ltms-ownkey
	want, err := hkdf.Expand(newHash, prk, string(t.Sum(info)), 8)
	if err != nil {
		return false, err
	}
<<<<<<< HEAD
	return bytes.Equal(want, random[24:]), nil
=======
	return bytes.Equal(want, msg[at:at+8]), nil
>>>>>>> claude/project-thread-d9ltms-ownkey
}
