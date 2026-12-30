package inspect

import (
	"context"
	"io"
	"net/http"

	"github.com/irisariuan/snake-core/shared/content"
	"github.com/irisariuan/snake-core/shared/protobuf"
)

// A body that is Protobuf is edited as a text that stands for it (package
// protobuf). What a person wrote is made bytes again before it is sent.

// BodyProtobuf is Draft.BodyFormat and Reply.BodyFormat for such a text.
const BodyProtobuf = "protobuf"

// protoMost is how long the text may be, for each byte that a body may have.
const protoMost = 4

// bodyOf is what a text stands for (protobuf.None: for itself).
func bodyOf(text string, f protobuf.Format) ([]byte, error) {
	if f == protobuf.None {
		return []byte(text), nil
	}
	return f.Bytes(text)
}

// protoText is the text for a body that was kept with these headers.
// protobuf.None: there is none that stands for all of it.
func protoText(headers []string, data []byte, cut bool) (string, protobuf.Format) {
	if len(data) == 0 || cut {
		return "", protobuf.None
	}
	f := protobuf.FormatOf(contentType(headers))
	text, ok := f.Text(data, header(headers, f.EncodingHeader()), protoMost*max(holdBody, len(data)))
	if !ok {
		return "", protobuf.None
	}
	return text, f
}

// readProto reads a body that is Protobuf for a person to edit, who is not
// kept waiting for long. protobuf.None: it goes as it is. held is what it has
// of the hub's room, in any case.
func (x *Exchange) readProto(ctx context.Context, body *io.ReadCloser, h http.Header, length int64, upload bool) (text string, f protobuf.Format, held int) {
	hub := x.o.Hub
	f = protobuf.FormatOf(h.Get("Content-Type"))
	most := max(hub.Replies, holdBody)
	raw, ok, rest, held, _ := content.Texts{Most: most, Space: replyRoom{hub}, More: x.o.Decoder, Data: true}.Read(ctx, *body, h, length, upload)
	*body = rest
	if !ok {
		return "", protobuf.None, held
	}
	// One after the other: making a text takes a multiple of its room meanwhile.
	hub.texts.Lock()
	defer hub.texts.Unlock()
	text, ok = f.Text([]byte(raw), h.Get(f.EncodingHeader()), protoMost*most)
	if !ok || !hub.roomFor(len(text)) {
		return "", protobuf.None, held
	}
	return text, f, held + len(text)
}

// protoCame is what is kept of a body that rules changed.
func (x *Exchange) protoCame(b []byte, cut, sent bool) *BeforeBody {
	x.mu.Lock()
	lines := x.ev.RespHeaders
	if sent {
		lines = x.ev.ReqHeaders
	}
	x.mu.Unlock()
	hub := x.o.Hub
	hub.texts.Lock()
	defer hub.texts.Unlock()
	text, f := protoText(lines, b, cut)
	if f == protobuf.None {
		return &BeforeBody{Missing: true, Protobuf: true}
	}
	was := beforeBody(text)
	was.Protobuf = true
	return was
}

// isProto notes that the draft of an event has a text in place of its body.
func (h *Hub) isProto(id uint64, f protobuf.Format) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := range h.origins {
		if h.origins[i].id == id {
			h.origins[i].proto = f
		}
	}
}

// protoOf is what the body of a draft from an event stands for.
func (h *Hub) protoOf(id uint64) protobuf.Format {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.protoIs(id)
}

// protoIs is protoOf with h.mu held.
func (h *Hub) protoIs(id uint64) protobuf.Format {
	for _, o := range h.origins {
		if o.id == id {
			return o.proto
		}
	}
	return protobuf.None
}
