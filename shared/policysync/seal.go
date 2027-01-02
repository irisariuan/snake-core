package policysync

import (
	"bytes"
	"cmp"
	"compress/flate"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

// The document leaves a device sealed whole, as in iCloud: only its format can
// be read without the key, so that an older app knows to stop. The tunnels in
// it are sealed once more, for a device that does not share them.

var (
	// ErrNoKey: this device lacks the key that something was sealed with.
	ErrNoKey = errors.New("this device does not have the key for what your devices share")
	// ErrInTheOpen: the document is not sealed, so no device wrote it that has
	// the key.
	ErrInTheOpen = errors.New("what the devices share is not encrypted")
	// ErrTooLong: no device would open it.
	ErrTooLong = errors.New("what the devices share has become too large")
)

// mostOpened is how long a document may be once it is unpacked.
const mostOpened = 64 << 20

// KeySize is the length of a Key's Secret.
const KeySize = chacha20poly1305.KeySize

// Key opens what the devices share. Only they have it. Its secret is behind a
// pointer, so that printing something with a Key in it does not show it; only
// its JSON has it.
type Key struct {
	ID     string
	secret *[KeySize]byte
}

// NewKey makes a key.
func NewKey() Key {
	id, secret := make([]byte, 16), new([KeySize]byte)
	rand.Read(id)
	rand.Read(secret[:])
	return Key{ID: hex.EncodeToString(id), secret: secret}
}

// KeyOf is the key with this id and secret.
func KeyOf(id string, secret []byte) (Key, error) {
	if len(secret) != KeySize || id == "" || len(id) > 64 || strings.ContainsFunc(id, func(c rune) bool {
		return !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-')
	}) {
		return Key{}, errors.New("this is not a key")
	}
	return Key{ID: id, secret: (*[KeySize]byte)(slices.Clone(secret))}, nil
}

type savedKey struct {
	ID     string `json:"id"`
	Secret []byte `json:"secret"`
}

// MarshalJSON writes the key with its secret.
func (k Key) MarshalJSON() ([]byte, error) {
	if k.secret == nil {
		return nil, ErrNoKey
	}
	return json.Marshal(savedKey{k.ID, k.secret[:]})
}

// UnmarshalJSON takes a good key only (KeyOf).
func (k *Key) UnmarshalJSON(data []byte) error {
	var s savedKey
	if json.Unmarshal(data, &s) != nil {
		return errors.New("this is not a key") // without its text
	}
	got, err := KeyOf(s.ID, s.Secret)
	if err == nil {
		*k = got
	}
	return err
}

// String, GoString and LogValue keep the secret out of logs.
func (k Key) String() string       { return "key " + k.ID }
func (k Key) GoString() string     { return k.String() }
func (k Key) LogValue() slog.Value { return slog.StringValue(k.String()) }

// Keys are those that a device has. They are the Safe of a Round. Without one
// it seals nothing: whoever has them makes the first (NewKey), and only on the
// person's first device, or the devices could not read each other.
type Keys []Key

// LogValue is Key.LogValue.
func (k Keys) LogValue() slog.Value { return slog.StringValue(fmt.Sprint([]Key(k))) }

// documents is what a document is sealed as: it does not open as tunnels.
const documents = "document "

// Open opens tunnels.
func (k Keys) Open(s Sealed) ([]byte, error) { return k.open(s, "") }

// Seal seals tunnels.
func (k Keys) Seal(data []byte, key string) (Sealed, error) { return k.seal(data, key, "") }

func (k Keys) find(id string) (Key, bool) {
	i := slices.IndexFunc(k, func(x Key) bool { return x.ID == id && x.secret != nil })
	if i < 0 {
		return Key{}, false
	}
	return k[i], true
}

func (k Keys) open(s Sealed, about string) ([]byte, error) {
	key, ok := k.find(s.Key)
	if !ok {
		return nil, ErrNoKey
	}
	a, err := chacha20poly1305.New(key.secret[:])
	if err != nil || len(s.Data) < a.NonceSize()+a.Overhead() {
		return nil, ErrUnreadable
	}
	n := a.NonceSize()
	out, err := a.Open([]byte{}, s.Data[:n], s.Data[n:], []byte(about+s.Key))
	if err != nil {
		return nil, ErrUnreadable
	}
	return out, nil
}

// seal takes the key with this id; "": the first by id, as Apple devices do.
func (k Keys) seal(data []byte, id, about string) (Sealed, error) {
	if id == "" {
		for _, x := range k {
			if x.secret != nil && (id == "" || cmp.Less(x.ID, id)) {
				id = x.ID
			}
		}
	}
	key, ok := k.find(id)
	if !ok {
		return Sealed{}, ErrNoKey
	}
	a, err := chacha20poly1305.New(key.secret[:])
	if err != nil {
		return Sealed{}, err
	}
	nonce := make([]byte, a.NonceSize(), a.NonceSize()+len(data)+a.Overhead())
	rand.Read(nonce)
	return Sealed{Key: id, Data: a.Seal(nonce, nonce, data, []byte(about+id))}, nil
}

// outside is a sealed document.
type outside struct {
	Format int     `json:"format"`
	Sealed *Sealed `json:"sealed,omitempty"`
}

// OpenDoc reads a sealed document, and says with which key (its id) it is
// sealed.
func (k Keys) OpenDoc(data []byte) (*Doc, string, error) {
	var o outside
	switch err := json.Unmarshal(data, &o); {
	case err != nil:
		return nil, "", ErrUnreadable
	case o.Format > namedListsFormat:
		return nil, "", ErrNewer
	case o.Sealed == nil:
		return nil, "", ErrInTheOpen
	}
	packed, err := k.open(*o.Sealed, documents)
	if err != nil {
		return nil, "", err
	}
	in, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(packed)), mostOpened+1))
	if err != nil || len(in) > mostOpened {
		return nil, "", ErrUnreadable
	}
	d, err := Read(in)
	if err != nil {
		return nil, "", err
	}
	return d, o.Sealed.Key, nil
}

// SealDoc is the document as it leaves the device. key is the id of the one it
// was sealed with before; "": that of the tunnels in it, or any.
func (k Keys) SealDoc(d *Doc, key string) ([]byte, error) {
	if key == "" && d.Vault != nil && !d.Vault.isRemoved() {
		if _, err := k.Open(*d.Vault); err == nil {
			key = d.Vault.Key
		}
	}
	if d.Format < Format || d.Format > namedListsFormat {
		return nil, ErrUnreadable
	}
	data, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	if len(data) > mostOpened {
		return nil, ErrTooLong
	}
	// Packed first: afterwards nothing makes it smaller.
	var b bytes.Buffer
	w, err := flate.NewWriter(&b, flate.DefaultCompression)
	if err == nil {
		_, err = w.Write(data)
	}
	if err == nil {
		err = w.Close()
	}
	if err != nil {
		return nil, err
	}
	s, err := k.seal(b.Bytes(), key, documents)
	if err != nil {
		return nil, err
	}
	return json.Marshal(outside{Format: d.Format, Sealed: &s})
}
