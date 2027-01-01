// Package extension runs extensions: small JavaScript files of the user that
// a rule calls. An extension only answers a question. In a policy
// (function connection) it says whether the policy takes a connection, in
// HTTPS interception (functions request, answer and websocket) it gets a
// message of a site that the rule names and says how that goes on. It never chooses a
// tunnel or a site.
//
// It can also ask for more (Wish): to keep values, alone or together with other
// extensions, to send them messages, and for something from the network. Each is a door that the person opens
// on this device.
//
// The code is not trusted. It opens no file and no connection, its time, memory
// and depth of calls are limited, and what it answers is checked here before
// anyone uses it. On computers and on the router it also runs in a process
// of its own without rights (Serve, there; Process, in the helper); on
// phones inside the VPN (Local).
//
// A Host stands before either: it knows the extensions, which of them the
// user has allowed, their logs, and it pauses one that keeps failing.
package extension

import (
	"errors"
	"fmt"
	"time"

	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/protobuf"
)

// The functions that an extension can have. Snake calls no others.
const (
	OnConnection = "connection"
	OnRequest    = "request"
	OnAnswer     = "answer"
	// OnMessage gets what another extension sent. Nothing waits for it.
	OnMessage = "message"
	// OnArrived gets the answer to a request of the extension, OnDownloaded
	// what Snake fetched for it. Nothing waits for them either.
	OnArrived    = "arrived"
	OnDownloaded = "downloaded"
	// OnTimer is called every so often (WishTimer).
	OnTimer = "timer"
	// OnWebSocket gets a message of a WebSocket.
	OnWebSocket = "websocket"
	// OnCall stands for a function that the code declares for rules (names.go).
	// It is not one that the code can have under this name.
	OnCall = "@function"
)

// functions are all of them.
var functions = []string{OnConnection, OnRequest, OnAnswer, OnMessage, OnArrived, OnDownloaded, OnTimer, OnWebSocket}

// CodeLimit is the most bytes the code of an extension has.
const CodeLimit = 256 << 10

// Limits are what one extension may use.
type Limits struct {
	// Connection and Message are the time for one answer: about a
	// connection, and about a message of a site.
	Connection, Message time.Duration
	// Start is the time for the code outside of its functions, which runs
	// once, before the first question.
	Start time.Duration
	// Memory is what its values may take, in bytes.
	Memory int
	// Depth is how deep calls may go. It stands for memory outside of
	// Memory: about 6 KB a call on x86, more on ARM.
	Depth int
	// Body is the most bytes of a message's body that it is given, and
	// Bodies the most of those of all messages that are looked at at once.
	Body, Bodies int
	// Store is the most bytes of names and values in one storage.
	Store int
	// Stores is the most of all storages together.
	Stores int
}

// The limits of the platforms. The router has those of a phone.
var (
	Phone    = Limits{Connection: 10 * time.Millisecond, Message: 250 * time.Millisecond, Start: 250 * time.Millisecond, Memory: 4 << 20, Depth: 200, Body: 256 << 10, Bodies: 2 << 20, Store: 256 << 10, Stores: 4 << 20}
	Computer = Limits{Connection: 10 * time.Millisecond, Message: 250 * time.Millisecond, Start: 250 * time.Millisecond, Memory: 16 << 20, Depth: 500, Body: 1 << 20, Bodies: 32 << 20, Store: 1 << 20, Stores: 32 << 20}
)

// time is how long one call of a function may take.
func (l Limits) time(function string) time.Duration {
	switch function {
	case OnConnection, OnCall:
		return l.Connection
	case OnRequest, OnAnswer, OnMessage, OnArrived, OnDownloaded, OnTimer, OnWebSocket:
		return l.Message
	}
	return l.Start
}

// Kind says why there is no answer.
type Kind string

const (
	// Code: the code has an error, or stopped with one.
	Code Kind = "code"
	// Answer: it answered with something that means nothing.
	Answer Kind = "answer"
	Time   Kind = "time"
	Memory Kind = "memory"
	// Busy: it is still at work on earlier questions.
	Busy Kind = "busy"
	// Large: the message has more headers than an extension is given. It was
	// not asked.
	Large Kind = "large"
	// Stopped: the engine itself is gone or could not start.
	Stopped Kind = "stopped"
	// Paused: it failed too often, see Host.
	Paused Kind = "paused"
	// NotAllowed: the user has not allowed this code on this device.
	NotAllowed Kind = "not allowed"
	// NoFunction: the code has a function for requests but none for answers,
	// or the other way round. That is no failure.
	NoFunction Kind = "function"
	// Missing: there is no extension of this name.
	Missing Kind = "missing"
)

// Error is a question without an answer.
type Error struct {
	Kind    Kind   `json:"kind"`
	Message string `json:"message"`
	// Line and Column are where in the code, from 1; 0 if not known.
	Line   int `json:"line,omitempty"`
	Column int `json:"column,omitempty"`
}

func (e *Error) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("line %d: %s", e.Line, e.Message)
	}
	return e.Message
}

// KindOf is the Kind of an error of this package, "" for others.
func KindOf(err error) Kind {
	var e *Error
	if errors.As(err, &e) {
		return e.Kind
	}
	return ""
}

// event says whether a function gets something that nobody waits for.
func event(function string) bool {
	return function == OnMessage || function == OnArrived || function == OnDownloaded || function == OnTimer
}

func noFunction(name string) *Error {
	return &Error{Kind: NoFunction, Message: "the code has no function " + name}
}

// CheckName says what is wrong with the name of an extension. A name stands
// in rules, so it has none of the signs that have a meaning there.
func CheckName(name string) error { return match.CheckExtensionName(name) }

// Connection is what function connection is told, as its argument c.
type Connection struct {
	// Names are the sites that the address was looked up for, or the name
	// the connection itself carries. Never nil in the script.
	Names    []string `json:"names"`
	Address  string   `json:"address"`
	Port     int      `json:"port"`
	Protocol string   `json:"protocol"` // "tcp" or "udp"
	// App is the program: its bundle or package id, else its path; ""
	// where it is not known. Apps has all that it goes by: also the paths
	// of the programs that started it or that it works for. Never nil in the
	// script.
	App     string   `json:"app"`
	Apps    []string `json:"apps"`
	Device  string   `json:"device"`  // a device that this one serves, or ""
	Network string   `json:"network"` // the saved router the device is at, or ""
	// Lookup: the name is being looked up, for connections that come after.
	// There is no address yet, and port and protocol are a guess.
	Lookup bool `json:"lookup"`
	// The time on the clock of the device. Weekday is 0 on Sunday.
	Hour    int `json:"hour"`
	Minute  int `json:"minute"`
	Weekday int `json:"weekday"`
}

// At sets the time.
func (c *Connection) At(t time.Time) {
	c.Hour, c.Minute, c.Weekday = t.Hour(), t.Minute(), int(t.Weekday())
}

// Verdict is the answer of function connection.
type Verdict struct {
	Yes   bool   `json:"yes,omitempty"`
	Block bool   `json:"block,omitempty"`
	Word  string `json:"word,omitempty"` // any other word
	// Starts are the triggers it started for the device.
	Starts []Start `json:"-"`
}

// Message is a request or an answer of a site, as the script gets it and as
// it gives it back.
type Message struct {
	URL    string `json:"url"`
	Method string `json:"method"`
	Status int    `json:"status,omitempty"` // of an answer
	// Headers have names in lower case. Those that say which site it is
	// for and where it ends (see fixed) come back as they were.
	Headers map[string][]string `json:"headers"`
	// Body is nil if the script does not get it: it is too long, or not
	// text. Then the script cannot change it either.
	Body *string `json:"-"`
	// Format: Body stands for Protobuf (package protobuf). A script has it as
	// protobuf then, and not as body: one that knows nothing of it is to find
	// no text, as for all that is none.
	Format protobuf.Format `json:"-"`
	// Protobuf says so to the script, and the script of what it gives back.
	Protobuf bool `json:"protobuf,omitempty"`
}

// Change is what function request or answer decided.
type Change struct {
	// Block: the message does not go on.
	Block bool
	// Reply: a request does not reach the site, and Message (its Status,
	// Headers and Body) is the answer to it.
	Reply bool
	// Message is the message as it goes on, unless Block is set. Its body
	// is nil if it stays as it was.
	Message Message
	// Data is what the body of Message stands for, if there is one.
	Data string
	// Starts are the triggers it started for the device.
	Starts []Start
	// Failed: one that only watches gave no answer. Of others the error says so.
	Failed bool
}

// SocketMessage is a message of a WebSocket, as the script gets it.
type SocketMessage struct {
	URL  string `json:"url"`  // of the WebSocket, with wss: or ws:
	Sent bool   `json:"sent"` // by the app, else by the site
	// Text is nil if the script does not get it, as Message.Body.
	Text *string `json:"-"`
	// Protobuf is the text that stands for it, if it can be read as that. It
	// can have a Text too, as short ones often look like one.
	Protobuf *string `json:"-"`
}

// SocketChange is what function websocket decided.
type SocketChange struct {
	Block bool
	// Text goes on in place of what came; nil: that stays. Data is what it
	// stands for: itself, unless it is Protobuf.
	Text     *string
	Data     string
	Protobuf bool
	// Starts are the triggers it started for the device.
	Starts []Start
	// Failed: one that only watches gave no answer. Of others the error says so.
	Failed bool
}

// Info is what a look at the code of an extension tells.
type Info struct {
	// Functions are those of Snake that the code has.
	Functions []string `json:"functions"`
	// Wishes are what it asks for beyond its answers. Read from the code,
	// not told by the script.
	Wishes []Wish `json:"wishes,omitempty"`
}
