package protobuf

import "strings"

// Format is how messages are put in a body.
type Format int

const (
	None        Format = iota // it is no Protobuf
	Message                   // the body is one
	GRPC                      // in frames, gRPC-Web with its trailers as the last
	GRPCWebText               // the same, as base64
	Connect                   // in frames, the last with JSON
)

// FormatOf is that of a body with this Content-Type: one message by itself
// (RFC 9996 and its older names, and application/proto of Connect), or the
// frames of gRPC, gRPC-Web or Connect.
func FormatOf(contentType string) Format {
	mt, _, _ := strings.Cut(contentType, ";")
	mt = strings.ToLower(strings.TrimSpace(mt))
	switch mt {
	case "application/protobuf", "application/x-protobuf", "application/x-protobuffer",
		"application/vnd.google.protobuf", "application/proto":
		return Message
	case "application/connect+proto":
		return Connect
	case "application/grpc", "application/grpc-web":
		return GRPC
	case "application/grpc-web-text":
		return GRPCWebText
	}
	if mt == "application/json+protobuf" { // that is JSON
		return None
	}
	if !strings.HasPrefix(mt, "application/") || !strings.HasSuffix(mt, "+proto") && !strings.HasSuffix(mt, "+protobuf") {
		return None
	}
	switch {
	case strings.HasPrefix(mt, "application/grpc-web-text"):
		return GRPCWebText
	case strings.HasPrefix(mt, "application/grpc"):
		return GRPC
	}
	return Message
}

// Framed reports whether the messages are in frames.
func (f Format) Framed() bool { return f >= GRPC }

// EncodingHeader names the header that says how frames are compressed ("":
// there are none).
func (f Format) EncodingHeader() string {
	switch f {
	case GRPC, GRPCWebText:
		return "Grpc-Encoding"
	case Connect:
		return "Connect-Content-Encoding"
	}
	return ""
}
