package config

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/irisariuan/snake-core/shared/match"
)

// Extension is a script that the person wrote (package shared/extension).
// Whether it may run is not in the settings, which come from other devices
// too: each device asks for that itself, for each version of the code.
type Extension struct {
	Name string `json:"name"`
	Code string `json:"code"`
	// From is set on one that is kept as a followed router has it.
	From *Origin `json:"from,omitempty"`
	// OnlyHere keeps it on this device (onlyhere.go).
	OnlyHere bool `json:"only_here,omitempty"`
}

// Origin says that a policy, a profile, a rule list or an extension is kept as
// a saved router has it (daemon/follow.go): what an app changes in it, but for a
// policy's switches, order and folder, is undone when it is saved. The
// helper sets it; what an app sends is not looked at.
type Origin struct {
	Router string `json:"router"`         // the router's key
	ID     int    `json:"id,omitempty"`   // a policy's at the router
	Name   string `json:"name,omitempty"` // a rule list's or an extension's at the router
}

const (
	// MaxExtensions is how many there can be.
	MaxExtensions = 64
	// MaxCode is the longest code of one extension and MaxCodes that of all,
	// in bytes.
	MaxCode  = 256 << 10
	MaxCodes = 1 << 20
	// maxCodeLines bounds what it takes to show what changed in it.
	maxCodeLines = 20000
)

// CheckExtensions says what is wrong with the extensions of settings.
func CheckExtensions(all []Extension) error {
	if len(all) > MaxExtensions {
		return fmt.Errorf("there are %d extensions: %d are the most", len(all), MaxExtensions)
	}
	seen, size := map[string]bool{}, 0
	for _, x := range all {
		if err := match.CheckExtensionName(x.Name); err != nil {
			return err
		}
		if key := match.ExtensionKey(x.Name); seen[key] {
			return fmt.Errorf("there are two extensions with the name %q", x.Name)
		} else {
			seen[key] = true
		}
		if len(x.Code) > MaxCode {
			return fmt.Errorf("the code of the extension %q is too long: %d KB are the most", x.Name, MaxCode>>10)
		}
		if codeLines(x.Code) > maxCodeLines {
			return fmt.Errorf("the code of the extension %q has too many lines: %d are the most", x.Name, maxCodeLines)
		}
		if !utf8.ValidString(x.Code) {
			return fmt.Errorf("the code of the extension %q is not text", x.Name)
		}
		size += len(x.Code)
	}
	if size > MaxCodes {
		return fmt.Errorf("the code of all extensions together is too long: %d KB are the most", MaxCodes>>10)
	}
	return nil
}

// codeLines counts lines as JavaScript does.
func codeLines(s string) int {
	n := 1 + strings.Count(s, "\n") + strings.Count(s, "\r") - strings.Count(s, "\r\n")
	return n + strings.Count(s, "\u2028") + strings.Count(s, "\u2029")
}

// ExtensionNames are the names of extensions, never nil.
func ExtensionNames(all []Extension) []string {
	names := []string{}
	for _, x := range all {
		names = append(names, x.Name)
	}
	return names
}

// ExtensionNames are the names of the extensions, never nil.
func (c *Config) ExtensionNames() []string { return ExtensionNames(c.Extensions) }
