package mitm

import (
	"encoding/binary"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	typeRRSIG dnsmessage.Type = 46
	// strippedTTL is how long a program may keep an answer without the
	// configuration, in seconds: once the site is no longer opened, the
	// program is to hide its name by itself again soon.
	strippedTTL = 60
)

// StripECH takes the ECH configurations out of the answer to a lookup of an
// HTTPS or SVCB record (RFC 9460), so that the program says the site's name
// in clear, to Snake. cfg is the ECHConfigList that a connection to the name
// on port 443 would have used, for ttl. ok is false, and the answer is to be
// left as it is, when there is none in it.
func StripECH(msg []byte) (out, cfg []byte, ttl time.Duration, ok bool) {
	var p dnsmessage.Parser
	if h, err := p.Start(msg); err != nil || !h.Response {
		return nil, nil, 0, false
	}
	if q, err := p.Question(); err != nil || q.Type != dnsmessage.TypeHTTPS && q.Type != dnsmessage.TypeSVCB {
		return nil, nil, 0, false
	}
	var m dnsmessage.Message
	if m.Unpack(msg) != nil {
		return nil, nil, 0, false
	}
	for _, sec := range []*[]dnsmessage.Resource{&m.Answers, &m.Authorities, &m.Additionals} {
		for i := range *sec {
			r := &(*sec)[i]
			switch b := r.Body.(type) {
			case *dnsmessage.HTTPSResource:
				ok = stripParams(&b.SVCBResource) || ok
			case *dnsmessage.SVCBResource:
				ok = stripParams(b) || ok
			default:
				continue
			}
			r.Header.TTL = min(r.Header.TTL, strippedTTL)
		}
	}
	if !ok {
		return nil, nil, 0, false
	}
	// The signatures of what was changed fit no more.
	m.AuthenticData = false
	for _, sec := range []*[]dnsmessage.Resource{&m.Answers, &m.Authorities, &m.Additionals} {
		keep := (*sec)[:0]
		for _, r := range *sec {
			if u, is := r.Body.(*dnsmessage.UnknownResource); is && u.Type == typeRRSIG && len(u.Data) >= 2 {
				if t := dnsmessage.Type(binary.BigEndian.Uint16(u.Data)); t == dnsmessage.TypeHTTPS || t == dnsmessage.TypeSVCB {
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
	cfg, ttl, _, _ = echFromAnswer(msg)
	return out, cfg, ttl, true
}

// stripParams takes the configuration out of one record, and out of the list
// of parameters that a program has to understand.
func stripParams(r *dnsmessage.SVCBResource) (had bool) {
	keep := r.Params[:0]
	for _, p := range r.Params {
		switch p.Key {
		case dnsmessage.SVCParamECH:
			had = true
			continue
		case dnsmessage.SVCParamMandatory:
			var v []byte
			for i := 0; i+1 < len(p.Value); i += 2 {
				if dnsmessage.SVCParamKey(binary.BigEndian.Uint16(p.Value[i:])) != dnsmessage.SVCParamECH {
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
	return had
}
