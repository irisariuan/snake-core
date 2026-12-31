// Package follow is how a device takes over a router's policies and keeps
// up with them: what is sent, who may ask, and how it is protected on the
// way. The router (github.com/irisariuan/snake) and the client core use the
// same code.
//
// A device has an Ed25519 key of its own for this. The router's owner
// allows that key once on the router's page; from then on the device may
// ask for the policies, and change them if the owner allowed that too.
//
//	device -> router  Request, signed with the device's key
//	router -> device  Reply: Waiting (the owner has not decided), Refused,
//	                  or an Answer
//
// The API is plain HTTP on the home network, so an Answer is encrypted: to
// a key made for this one request (Request.Box), and signed with the
// router's key, which the device saved when it was paired. It holds a key
// of the router's for one change (Answer.Turn): an Edit is encrypted to
// that, and because the router forgets the key once it was used, a change
// somebody recorded cannot be sent again.
//
// Other recorded requests are told by two values (Memory). Session is random
// and the router makes a new one when it starts and when its owner allows a
// device; Seq grows with every request in it. A request that does not fit is
// answered with Again, which has the values to use, and the device asks
// once more.
//
// Tunnel settings, tunnel keys and the devices of a policy are never sent.
package follow

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/match"
)

// Path is where the router answers.
const Path = "/api/client/follow"

// MaxBody is the longest answer a device reads, and MaxRequest the longest
// request the router reads: reading an Edit takes many times its size in
// memory, of which a router has little.
const (
	MaxBody    = 8 << 20
	MaxRequest = 2 << 20
)

// States of a Reply.
const (
	OK      = "ok"
	Waiting = "waiting" // the router's owner has not decided about the device
	Refused = "refused" // the owner said no, or took the device off the list
	Again   = "again"   // ask once more, with Reply.Memory
)

// Leak is the part of a policy's leak protection a device can do.
type Leak struct {
	DNSServer   string `json:"dns_server,omitempty"` // "": the tunnel's own
	DNSProtocol string `json:"dns_protocol,omitempty"`
	DNSTLSName  string `json:"dns_tls_name,omitempty"`
	DNSDoHPath  string `json:"dns_doh_path,omitempty"`
	BlockDoT    bool   `json:"block_dot,omitempty"`
	BlockDoH    bool   `json:"block_doh,omitempty"`
	BlockQUIC   bool   `json:"block_quic,omitempty"`
	WebRTC      bool   `json:"webrtc,omitempty"`     // calls follow the policy
	BlockIPv6   bool   `json:"block_ipv6,omitempty"` // else IPv6 takes the tunnel
}

// Tunnel is a tunnel of the router, by name only.
type Tunnel struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Policy is a policy of the router that applies to the device that asks.
type Policy struct {
	ID         int      `json:"id"`
	Name       string   `json:"name"`
	Enabled    bool     `json:"enabled"`
	Tunnels    []Tunnel `json:"tunnels"`
	Selection  string   `json:"selection,omitempty"` // the router's word
	KillSwitch bool     `json:"kill_switch,omitempty"`
	DropMode   string   `json:"drop_mode,omitempty"`
	Country    string   `json:"expected_country,omitempty"`
	Domains    []string `json:"domains,omitempty"`
	ASNs       []int    `json:"asns,omitempty"`
	CIDRs      []string `json:"cidrs,omitempty"`
	Lists      []string `json:"lists,omitempty"` // names of Policies.Lists
	Leak       Leak     `json:"leak,omitzero"`
	// Whole: the policy takes all traffic of the device (it lists devices
	// and no destinations); its rules only block.
	Whole bool `json:"whole,omitempty"`
	// Offered: apps may hand connections to this policy by name.
	Offered bool `json:"offered,omitempty"`
	// IgnoreCNAME: rules are for the name asked, not its aliases.
	IgnoreCNAME bool `json:"ignore_cname,omitempty"`
	// Content: the policy has rules for intercepted contents, which stay
	// on the router.
	Content bool `json:"content,omitempty"`
}

// List is a rule list that policies share.
type List struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Domains     []string `json:"domains,omitempty"`
	ASNs        []int    `json:"asns,omitempty"`
	CIDRs       []string `json:"cidrs,omitempty"`
}

// Policies are a router's policies for one device, in the order in which
// they are tried.
type Policies struct {
	Policies []Policy `json:"policies"`
	Lists    []List   `json:"lists,omitempty"`
	// Others counts the policies left out: they are for other devices.
	Others int `json:"others,omitempty"`
	// MayEdit: the owner lets this device change the policies.
	MayEdit bool `json:"may_edit,omitempty"`

	// Extensions are those that the policies' rules name.
	Extensions []Extension `json:"extensions,omitempty"`
	// Scripted and Order are on the way only: see Sent.
	Scripted []Scripted `json:"scripted,omitempty"`
	Order    []int      `json:"order,omitempty"`
}

// Scripted is what a policy has besides what Policies says of it.
type Scripted struct {
	ID int `json:"id"`
	// Rules are its extension: rules and At their places in its Domains,
	// going up.
	Rules []string `json:"rules"`
	At    []int    `json:"at"`
	// Policy is the policy without them when it is not in Policies.
	Policy *Policy `json:"policy,omitempty"`
}

// Extension is a script of the router's. Each device asks its own person
// before it runs one.
type Extension struct {
	Name string `json:"name"`
	Code string `json:"code"`
}

// Sent is p as it goes to a device. One that is older than extensions reads
// Policies only, and would take an extension: rule for one whose extension
// fails, which can take all connections. So these rules are in Scripted, with
// the policies that take nothing without them, and Order has the ids of all.
// Whole puts them together again.
func (p Policies) Sent() Policies {
	if !slices.ContainsFunc(p.Policies, Policy.scripted) {
		// Rules in Hiss stay whole: a device that does not know extensions does not
		// know Hiss either.
		if !slices.ContainsFunc(p.Policies, func(x Policy) bool { return hiss.Headed(strings.Join(x.Domains, "\n")) }) {
			p.Extensions = nil
		}
		return p
	}
	all := p.Policies
	p.Policies, p.Scripted, p.Order = []Policy{}, nil, nil
	for _, x := range all {
		p.Order = append(p.Order, x.ID)
		if x.scripted() {
			s := Scripted{ID: x.ID}
			for i, r := range x.Domains {
				if match.IsExtension(r) {
					s.Rules, s.At = append(s.Rules, r), append(s.At, i)
				}
			}
			x = x.WithoutExtensions()
			if !x.takes() {
				s.Policy = &x
			}
			p.Scripted = append(p.Scripted, s)
			if s.Policy != nil {
				continue
			}
		}
		p.Policies = append(p.Policies, x)
	}
	return p
}

// Whole is what was Sent.
func (p Policies) Whole() Policies {
	if len(p.Order) == 0 {
		p.Scripted = nil
		return p
	}
	byID := map[int]Policy{}
	for _, x := range p.Policies {
		byID[x.ID] = x
	}
	for _, s := range p.Scripted {
		x, ok := byID[s.ID]
		if s.Policy != nil && s.Policy.ID == s.ID {
			x, ok = *s.Policy, true
		}
		if !ok || len(s.At) != len(s.Rules) {
			continue
		}
		rest := x.Domains
		x.Domains = make([]string, 0, len(rest)+len(s.Rules))
		for i, r := range s.Rules {
			n := min(max(s.At[i]-len(x.Domains), 0), len(rest))
			x.Domains = append(append(x.Domains, rest[:n]...), r)
			rest = rest[n:]
		}
		x.Domains = append(x.Domains, rest...)
		byID[s.ID] = x
	}
	p.Policies = []Policy{}
	for _, id := range p.Order {
		if x, ok := byID[id]; ok {
			delete(byID, id)
			p.Policies = append(p.Policies, x)
		}
	}
	p.Scripted, p.Order = nil, nil
	return p
}

func (p Policy) scripted() bool { return slices.ContainsFunc(p.Domains, match.IsExtension) }

// WithoutExtensions is the policy as a device sees it that does not know of
// extensions.
func (p Policy) WithoutExtensions() Policy {
	if p.scripted() {
		p.Domains = slices.DeleteFunc(slices.Clone(p.Domains), match.IsExtension)
	}
	return p
}

// takes: a rule of the policy is not just an exclusion.
func (p Policy) takes() bool {
	return len(p.ASNs)+len(p.CIDRs)+len(p.Lists) > 0 ||
		slices.ContainsFunc(p.Domains, func(r string) bool { return !strings.HasPrefix(strings.TrimSpace(r), "!") })
}

// Rev names the policies as they are: the same text for the same content.
// Devices send it in the clear, so it is made with a secret of the
// router's: nobody can check a guess about the policies against it.
func (p Policies) Rev(key ed25519.PrivateKey) string {
	b, _ := json.Marshal(p)
	m := hmac.New(sha256.New, message(revWord, string(key.Seed())))
	m.Write(b)
	return hex.EncodeToString(m.Sum(nil)[:16])
}

// Edit changes one policy of the router. Base is the policy as the device
// had it: the router refuses the change when it is no longer so. New has
// the changed values; its Tunnels, Offered, Whole, Content, IgnoreCNAME and
// Enabled are not looked at.
type Edit struct {
	Base Policy `json:"base"`
	New  Policy `json:"new"`
}

// Answer is what a device that is allowed gets.
type Answer struct {
	Rev string `json:"rev"`
	// Policies is nil when the device has this Rev already.
	Policies *Policies `json:"policies,omitempty"`
	// Turn is the router's key for one Edit, base64; "" when the device
	// may not make any.
	Turn string `json:"turn,omitempty"`
	// Problem is why the request's Edit was not made.
	Problem string `json:"problem,omitempty"`
}

// Request is a device's question.
type Request struct {
	Device string `json:"device"` // its public key, base64
	Name   string `json:"name"`   // for the router's owner
	Nonce  string `json:"nonce"`  // random, base64
	// Seq grows with every request of the device in a session, so the
	// router takes none twice.
	Seq int64 `json:"seq"`
	// Session is the router's, from its last Again.
	Session string `json:"session,omitempty"`
	Box     string `json:"box"` // X25519 key for the answer, base64
	Rev     string `json:"rev,omitempty"`
	Turn    string `json:"turn,omitempty"` // Answer.Turn that Edit is for
	Edit    string `json:"edit,omitempty"` // an Edit, sealed to Turn, base64
	Sig     string `json:"sig"`
}

// Reply is the router's answer to a Request, signed whatever it says.
type Reply struct {
	State string `json:"state"`
	// The Answer, sealed to the request's Box with the router's Box (OK
	// only).
	Box  string `json:"box,omitempty"`
	Data string `json:"data,omitempty"`
	// Memory is what the next request is made with (Again only).
	Memory Memory `json:"memory,omitzero"`
	Sig    string `json:"sig,omitempty"`
}

// Memory is what a device keeps between its requests to one router. It
// saves Request.Memory before it sends a request, and sends one at a time.
// A device that lost it is told by Again.
type Memory struct {
	Session string `json:"session,omitempty"`
	Seq     int64  `json:"seq,omitempty"`
}

// Memory is what the device keeps once it made the request.
func (r Request) Memory() Memory { return Memory{r.Session, r.Seq} }

// The words before what is signed or derived keep each use of a key apart
// from every other.
const (
	requestWord = "snake-follow-request-v1"
	replyWord   = "snake-follow-reply-v1"
	answerWord  = "snake-follow-answer-v1"
	editWord    = "snake-follow-edit-v1"
	revWord     = "snake-follow-rev-v1"
)

// message joins parts so that no two lists give the same bytes.
func message(parts ...string) []byte {
	var b []byte
	for _, p := range parts {
		b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
		b = append(b, p...)
	}
	return b
}

func (r Request) message(router string) []byte {
	return message(requestWord, router, r.Device, r.Name, r.Nonce, strconv.FormatInt(r.Seq, 10), r.Session, r.Box, r.Rev, r.Turn, r.Edit)
}

func replyMessage(r Request, a Reply) []byte {
	return message(replyWord, r.Device, r.Nonce, r.Box, r.Turn, a.State, a.Box, a.Data, a.Memory.Session, strconv.FormatInt(a.Memory.Seq, 10))
}

var b64 = base64.StdEncoding

// Code is a short form of a device's key, shown on the device and on the
// router's page so that the owner allows the right one. It is long enough
// (80 bits) that nobody finds another key with the same code.
func Code(device string) string {
	sum := sha256.Sum256([]byte(device))
	h := strings.ToUpper(hex.EncodeToString(sum[:10]))
	return h[:4] + " " + h[4:8] + " " + h[8:12] + " " + h[12:16] + " " + h[16:]
}

// NameMax is the longest name of a device, in letters.
const NameMax = 40

// CleanName is a device's name without what a page should not show.
func CleanName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > NameMax {
		s = strings.TrimSpace(string(r[:NameMax]))
	}
	return s
}

func publicKey(s string) (ed25519.PublicKey, error) {
	b, err := b64.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize || b64.EncodeToString(b) != s {
		return nil, errors.New("not a key")
	}
	return b, nil
}

// Ask makes a request to the router with the public key router (base64). m
// is the Memory of the device's request before, or of the router's Again;
// rev is what the device has. edit (nil: none) is sealed to turn, from the
// answer before. The returned function checks the router's reply and opens
// it: the Answer is nil when the state is not OK.
func Ask(device ed25519.PrivateKey, router, name string, m Memory, rev, turn string, edit *Edit) (Request, func(Reply) (*Answer, error), error) {
	box, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Request{}, nil, err
	}
	nonce := make([]byte, 24)
	rand.Read(nonce)
	r := Request{Device: b64.EncodeToString(device.Public().(ed25519.PublicKey)), Name: CleanName(name),
		Nonce: b64.EncodeToString(nonce), Seq: m.Seq + 1, Session: m.Session, Box: b64.EncodeToString(box.PublicKey().Bytes()), Rev: rev}
	if edit != nil {
		if turn == "" {
			return Request{}, nil, errors.New("this device may not change the router's policies")
		}
		e := *edit
		e.Base.Tunnels, e.New.Tunnels = nil, nil // not looked at
		b, err := json.Marshal(e)
		if err != nil {
			return Request{}, nil, err
		}
		r.Turn = turn
		if r.Edit, err = seal(box, turn, message(editWord, router, r.Device, r.Nonce), b); err != nil {
			return Request{}, nil, err
		}
		if len(r.Edit) > MaxRequest-4096 {
			return Request{}, nil, errors.New("the policy has too many rules to be changed from this device")
		}
	}
	r.Sig = b64.EncodeToString(ed25519.Sign(device, r.message(router)))
	open := func(a Reply) (*Answer, error) {
		key, err := publicKey(router)
		if err != nil {
			return nil, errors.New("the router's key is not usable")
		}
		sig, err := b64.DecodeString(a.Sig)
		if err != nil || !ed25519.Verify(key, replyMessage(r, a), sig) {
			return nil, errors.New("the router's answer is not signed with its key")
		}
		switch a.State {
		case OK:
		case Waiting, Refused, Again:
			return nil, nil
		default:
			return nil, errors.New("this device's snake is too old for the router's answer")
		}
		b, err := unseal(box, a.Box, message(answerWord, router, r.Device, r.Nonce), a.Data)
		if err != nil {
			return nil, err
		}
		out := &Answer{}
		if err := json.Unmarshal(b, out); err != nil {
			return nil, err
		}
		return out, nil
	}
	return r, open, nil
}

// keyLen is the length of a key in base64.
const keyLen = 44

// maxSeq is far from where counting on would overflow.
const maxSeq = 1 << 62

// Verify checks that a request was made for the router with this public key
// (base64), by the device it names, and that its parts, but for Edit, are
// short and fit to keep and show. A request that was recorded passes again:
// the router also checks that Session is the one it made when it started or
// last allowed a device, and Seq larger than the device's last one, also of
// a device that waits. If not, it answers with SayAgain and does nothing.
func (r Request) Verify(router string) error {
	if r.Name != CleanName(r.Name) || len(r.Rev) > 64 || len(r.Box) != keyLen || len(r.Turn) > keyLen || len(r.Nonce) > 88 || len(r.Sig) > 88 || len(r.Session) > keyLen || r.Seq <= 0 || r.Seq > maxSeq {
		return errors.New("the request is not made as it should be")
	}
	key, err := publicKey(r.Device)
	if err != nil {
		return errors.New("the device's key is not usable")
	}
	if n, err := b64.DecodeString(r.Nonce); err != nil || len(n) < 16 || len(n) > 64 {
		return errors.New("nonce: want 16 to 64 random bytes")
	}
	sig, err := b64.DecodeString(r.Sig)
	if err != nil || !ed25519.Verify(key, r.message(router), sig) {
		return errors.New("the request is not signed with the device's key")
	}
	return nil
}

// Turn is the router's side of Answer.Turn. It is good for one Edit of one
// device: the router keeps it for the device it sent it to, and drops it
// before it makes the change that Open gives.
type Turn struct{ key *ecdh.PrivateKey }

// NewTurn makes a key for one edit.
func NewTurn() (Turn, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	return Turn{k}, err
}

// Public is what goes in Answer.Turn; "" for the zero Turn.
func (t Turn) Public() string {
	if t.key == nil {
		return ""
	}
	return b64.EncodeToString(t.key.PublicKey().Bytes())
}

// Open reads the edit of a verified request made for this turn.
func (t Turn) Open(r Request, router string) (Edit, error) {
	if t.key == nil || r.Turn != t.Public() {
		return Edit{}, errors.New("the change was made for another turn")
	}
	b, err := unseal(t.key, r.Box, message(editWord, router, r.Device, r.Nonce), r.Edit)
	if err != nil {
		return Edit{}, err
	}
	var e Edit
	if err := json.Unmarshal(b, &e); err != nil {
		return Edit{}, err
	}
	if e.New.ID != e.Base.ID {
		return Edit{}, errors.New("a change is of one policy")
	}
	return e, nil
}

// Say is the reply to a verified request without an Answer: Waiting or
// Refused.
func Say(state string, r Request, key ed25519.PrivateKey) Reply {
	return Reply{State: state}.signed(r, key)
}

// SayAgain is the reply to a verified request whose Session or Seq does not
// fit: m has the router's session and the last Seq it took from the device.
func SayAgain(m Memory, r Request, key ed25519.PrivateKey) Reply {
	return Reply{State: Again, Memory: m}.signed(r, key)
}

func (a Reply) signed(r Request, key ed25519.PrivateKey) Reply {
	a.Sig = b64.EncodeToString(ed25519.Sign(key, replyMessage(r, a)))
	return a
}

// Reply seals an answer to a verified request.
func (a Answer) Reply(r Request, key ed25519.PrivateKey) (Reply, error) {
	box, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Reply{}, err
	}
	b, err := json.Marshal(a)
	if err != nil {
		return Reply{}, err
	}
	router := b64.EncodeToString(key.Public().(ed25519.PublicKey))
	data, err := seal(box, r.Box, message(answerWord, router, r.Device, r.Nonce), b)
	if err != nil {
		return Reply{}, err
	}
	if len(data) > MaxBody-4096 {
		return Reply{}, errors.New("the policies have too many rules to be sent")
	}
	return Reply{State: OK, Box: b64.EncodeToString(box.PublicKey().Bytes()), Data: data}.signed(r, key), nil
}

// aead is the cipher for one message between two X25519 keys. The info
// names the use and the request's nonce, so its key is used once and the
// GCM nonce can be zero.
func aead(own *ecdh.PrivateKey, peer string, info []byte) (cipher.AEAD, error) {
	b, err := b64.DecodeString(peer)
	if err != nil {
		return nil, errors.New("not a key")
	}
	pub, err := ecdh.X25519().NewPublicKey(b)
	if err != nil {
		return nil, errors.New("not a key")
	}
	shared, err := own.ECDH(pub) // refuses keys that give a known secret
	if err != nil {
		return nil, errors.New("not a key")
	}
	key, err := hkdf.Key(sha256.New, shared, nil, string(info), 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func seal(own *ecdh.PrivateKey, peer string, info, text []byte) (string, error) {
	c, err := aead(own, peer, info)
	if err != nil {
		return "", err
	}
	return b64.EncodeToString(c.Seal(nil, make([]byte, c.NonceSize()), text, nil)), nil
}

func unseal(own *ecdh.PrivateKey, peer string, info []byte, data string) ([]byte, error) {
	c, err := aead(own, peer, info)
	if err != nil {
		return nil, err
	}
	b, err := b64.DecodeString(data)
	if err == nil {
		b, err = c.Open(nil, make([]byte, c.NonceSize()), b, nil)
	}
	if err != nil {
		return nil, errors.New("the message cannot be read")
	}
	return b, nil
}

// Same reports whether two versions of a policy have the same settings, so
// that a change made from one can be made to the other. Whether it is on or
// offered, its tunnels and its content rules do not count.
func (p Policy) Same(q Policy) bool {
	return p.ID == q.ID && p.Name == q.Name && p.Selection == q.Selection && p.KillSwitch == q.KillSwitch &&
		p.DropMode == q.DropMode && p.Country == q.Country && p.Leak == q.Leak && p.Whole == q.Whole && p.IgnoreCNAME == q.IgnoreCNAME &&
		slices.Equal(p.Domains, q.Domains) && slices.Equal(p.ASNs, q.ASNs) && slices.Equal(p.CIDRs, q.CIDRs) && slices.Equal(p.Lists, q.Lists)
}
