package content

import (
	"regexp"
	"strings"
)

// Login reports whether something of this name lets people in, or is likely
// to. Too many are better than too few.
func Login(name string) bool {
	name = strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(name))
	if strings.HasPrefix(name, "accesscontrol") {
		return false
	}
	switch name {
	case "sid", "sig", "state", "pass", "pwd", "otp", "pin", "nonce":
		return true
	}
	for _, s := range []string{"key", "code", "sessid", "sessionid"} {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	for _, s := range []string{"auth", "token", "secret", "apikey", "password", "passwd", "passcode", "session", "credential", "csrf", "xsrf", "signature",
		"accesskey", "cookie", "jwt", "assertion", "saml", "ticket", "refresh"} {
		if strings.Contains(name, s) {
			return true
		}
	}
	return false
}

var token = regexp.MustCompile(`(?i)^(bearer|basic|digest|negotiate) |\beyJ[\w-]+\.[\w-]+\.`)

// IsLogin reports whether a value is a login whatever its name.
func IsLogin(value string) bool { return token.MatchString(value) }
