package ovpn

import (
	"fmt"
	"regexp"
)

// masked is logf without the user name: the library logs it, and the log
// is shown in the apps.
func masked(logf func(format string, args ...any), user string) func(format string, args ...any) {
	if user == "" {
		return logf
	}
	name := regexp.MustCompile(`(^|[^\pL\pN_])` + regexp.QuoteMeta(user) + `($|[^\pL\pN_])`)
	return func(format string, args ...any) {
		s := fmt.Sprintf(format, args...)
		for range 2 { // names beside each other share the character between
			s = name.ReplaceAllString(s, "${1}(user name)${2}")
		}
		logf("%s", s)
	}
}
