package mitm

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	typeRRSIG dnsmessage.Type = 46
	// strippedTTL is how long a program may keep an answer without the
	// configuration, in seconds: once the site is no longer opened, the
	// program is to hide its name by itself again soon.
	strippedTTL = 60
	// StrippedFor is how long such an answer may still be in use: kept by
	// the system and by the program, one after the other, and some time more.
	StrippedFor = 3 * time.Minute
)

// Alias returns the name that the answer to a lookup of an HTTPS record sends
// the program on to ("": none). https is false if it is another answer.
func Alias(msg []byte) (to string, https bool) {
	if !asksHTTPS(msg) {
		return "", false
	}
	_, _, alias, _ := echFromAnswer(msg)
	return strings.ToLower(alias), true
}

// asksHTTPS: an answer about the HTTPS record of a site on port 443. For
// another port the name begins with it: "_8443._https" (RFC 9460, 9.1).
func asksHTTPS(msg []byte) bool {
	var p dnsmessage.Parser
	if h, err := p.Start(msg); err != nil || !h.Response {
		return false
	}
	q, err := p.Question()
	return err == nil && q.Type == dnsmessage.TypeHTTPS && !strings.HasPrefix(q.Name.String(), "_")
}

// StripECH takes the ECH configurations for port 443 out of the answer to a
// lookup of an HTTPS record (RFC 9460), so that the program says the site's
// name in clear, to Snake. The addresses in the records go too: Snake knows a
// site's addresses from the lookups of them. cfg is the ECHConfigList that a
// connection to the name would have used, for ttl. ok is false, and the
// answer is to be left as it is, when there is none in it that Snake can use
// in the program's place.
func StripECH(msg []byte) (out, cfg []byte, ttl time.Duration, ok bool) {
	if !asksHTTPS(msg) {
		return nil, nil, 0, false
	}
	if cfg, ttl, _, _ = echFromAnswer(msg); cfg == nil || !usable(cfg) {
		return nil, nil, 0, false
	}
	var m dnsmessage.Message
	if m.Unpack(msg) != nil {
		return nil, nil, 0, false
	}
	for _, sec := range []*[]dnsmessage.Resource{&m.Answers, &m.Authorities, &m.Additionals} {
		for i := range *sec {
			r := &(*sec)[i]
			b, is := r.Body.(*dnsmessage.HTTPSResource)
			if !is || !on443(&b.SVCBResource) {
				continue
			}
			stripParams(&b.SVCBResource)
			r.Header.TTL = min(r.Header.TTL, strippedTTL)
		}
	}
	// The signatures of what was changed fit no more.
	m.AuthenticData = false
	for _, sec := range []*[]dnsmessage.Resource{&m.Answers, &m.Authorities, &m.Additionals} {
		keep := (*sec)[:0]
		for _, r := range *sec {
			if u, is := r.Body.(*dnsmessage.UnknownResource); is && u.Type == typeRRSIG && len(u.Data) >= 2 {
				if t := dnsmessage.Type(binary.BigEndian.Uint16(u.Data)); t == dnsmessage.TypeHTTPS {
					continue
				}
			}
			keep = append(keep, r)
		}
		*sec = keep
	}
	out, err := m.Pack()
	if err != nil {
		return nil, nil, 0, false
	}
	return out, cfg, ttl, true
}

// errUsable ends the handshake that usable begins.
var errUsable = errors.New("the hello was made")

type nowhere struct{ net.Conn }

func (nowhere) Write([]byte) (int, error) { return 0, errUsable }
func (nowhere) Close() error              { return nil }

// usable reports whether Snake can hide a name with the configuration: it
// may know none of the algorithms in it.
func usable(cfg []byte) bool {
	err := tls.Client(nowhere{}, &tls.Config{ServerName: "a.example", MinVersion: tls.VersionTLS13, EncryptedClientHelloConfigList: cfg}).Handshake()
	return errors.Is(err, errUsable)
}

// stripped reports whether a parameter is taken out.
func stripped(k dnsmessage.SVCParamKey) bool {
	return k == dnsmessage.SVCParamECH || k == dnsmessage.SVCParamIPv4Hint || k == dnsmessage.SVCParamIPv6Hint
}

// stripParams takes the configuration and the addresses out of one record,
// and out of the list of parameters that a program has to understand.
func stripParams(r *dnsmessage.SVCBResource) {
	keep := r.Params[:0]
	for _, p := range r.Params {
		if stripped(p.Key) {
			continue
		}
		if p.Key == dnsmessage.SVCParamMandatory {
			var v []byte
			for i := 0; i+1 < len(p.Value); i += 2 {
				if !stripped(dnsmessage.SVCParamKey(binary.BigEndian.Uint16(p.Value[i:]))) {
					v = append(v, p.Value[i], p.Value[i+1])
				}
			}
			if len(v) == 0 {
				continue
			}
			p.Value = v
		}
		keep = append(keep, p)
	}
	r.Params = keep
}
