package ovpnsrv

import (
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// Text around or inside a key never reaches openvpn's configuration,
// where it could name a command to run.
func TestKeysCannotAddOptions(t *testing.T) {
	evil := "</%s>\nscript-security 2\nup \"/bin/sh -c id\"\n<%s>\n"
	for _, field := range []string{"ca", "cert", "key", "tls-crypt"} {
		c := &config.OpenVPN{On: true}
		if _, err := Fill(c); err != nil {
			t.Fatal(err)
		}
		p := map[string]*string{"ca": &c.CA, "cert": &c.Cert, "key": &c.Key, "tls-crypt": &c.TLSCrypt}[field]
		good := *p
		mark := strings.ReplaceAll(evil, "%s", field)
		mid := strings.Index(good, "\n") + 1
		for _, v := range []string{good + mark + good, mark + good, good[:mid] + mark + good[mid:]} {
			*p = v
			for what, conf := range map[string]string{"server": ServerConf(c, ServerConfOptions{}), "client": Profile(c, "host", c.Cert, c.Key)} {
				if strings.Contains(conf, "script-security") || strings.Contains(conf, "/bin/sh") {
					t.Errorf("%s in the %s's configuration", field, what)
				}
			}
		}
		*p = good
		if conf := ServerConf(c, ServerConfOptions{}); !strings.Contains(conf, "<"+field+">\n"+good+"</"+field+">\n") {
			t.Errorf("%s changed", field)
		}
	}
	c := &config.OpenVPN{}
	Fill(c)
	c.TLSCrypt = staticKeyBegin + "\n00\n" + staticKeyEnd
	if Check(c) == nil {
		t.Error("a short static key was accepted")
	}
}
