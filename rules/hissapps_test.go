package rules

import (
	"fmt"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-hiss"
)

// Every form of an app in a policy's box has one in Hiss that fits the same apps, also
// with a tag.
func TestConvertAppForms(t *testing.T) {
	forms := []string{
		"curl", "Google Chrome", "Google Chrome*", "~chrome", "=curl", "=Curl", "c?rl", "[ab]rew", "re:^py(thon)?3$", "/^python3(\\.\\d+)?$/", "curl.exe", "a#b", `say "hi"`, "it's", "$home", "a$$b", "caffè",
		"name:curl", "name:Google Chrome*", "name:~chrome", "name:=Curl", "name:re:^py", `name:/^python3(\.\d+)?$/`, "name:/py/", "name:id:x", "name:where:~x", "name:children:x", "name:device:x", "name:path:x", "(x)", "a # b", "name:/a/b/", "name:exact:x", "name:folder:x", "name:pid:1", "name:group:x", "NAME: curl",
		"/Applications/Safari.app", "/Applications/Safari.app/", "/opt/tools/*/bin/curl", "/opt/[ab]*/x?", `C:\Program Files\App\app.exe`, `C:/Program Files/App`, `\\server\share\tool.exe`, "path:/usr/bin/curl", "/opt/a $x/b#c", "/opt/a (b), c/d",
		"folder:/Users/me/Tools", "folder:/Users/me/Tools/", `folder:C:\Tools`, "exact:/usr/bin/curl", `exact:C:\Tools\a.exe`,
		"where:/Users/*/Downloads/**", "where:~/node_modules/", `where:~\node_modules\`, "where:re:^/opt/(a|b)/bin/", "where:/a/[!x]*/b", `where:C:\Users\*\Downloads\**`,
		"pid:4321", "id:com.apple.Safari", "id:com.apple.*", "ID:com.apple.Safari", "Folder:/Users/me/Tools",
	}
	for _, f := range forms {
		forms = append(forms, "children:"+f, "children[depth=1]:"+f, "children[depth=3]:"+f)
	}
	forms = append(forms, "device:phone", "device:~ipad", "device:02:00:00:00:00:01", "device:10.0.0.7", "device:10.0.0.0/8", "group:Kids", "group:my kids", "device:/x/", "device:=x")
	n := 0
	for _, f := range forms {
		for _, opts := range []string{"[tag=x]:", "[tag=x;route=false]:"} {
			old, err := config.ParseApp(opts + f)
			if err != nil {
				t.Errorf("%q: %v", f, err)
				continue
			}
			r, err := Convert(ToConvert{Apps: []string{opts + f}, Text: "app[tag=x]:a.example"})
			if err != nil || r.Lost > 0 {
				t.Errorf("%q has no form: %q %v %v", opts+f, r.Text, r.Notes, err)
				continue
			}
			whole := false // a line of its own
			for _, l := range strings.Split(r.Text, "\n") {
				whole = whole || strings.HasPrefix(l, "app(") || strings.HasPrefix(l, "device(") || strings.HasPrefix(l, "group(")
			}
			if whole == old.Limited {
				t.Errorf("%q: %q: the whole app goes this way: %v", opts+f, r.Text, whole)
			}
			s, errs := hiss.Compile(r.Text, hiss.Connections)
			if len(errs) > 0 || config.CheckHissApps(s) != nil {
				t.Errorf("%q: %q: %v %v", f, r.Text, errs, config.CheckHissApps(s))
				continue
			}
			now := []config.AppRule{}
			for _, all := range config.HissApps(s) {
				now = append(now, all...)
			}
			if len(now) != 1 || say(old) != say(now[0]) {
				t.Errorf("%q: %q means another app: %v, not %s", f, r.Text, now, say(old))
			}
			n++
		}
	}
	t.Log(n, "forms")
}

// say is all of an app rule that Match looks at.
func say(r config.AppRule) string {
	where := ""
	if r.Where != nil {
		where = r.Where.String()
	}
	return fmt.Sprintf("%s glob=%v %q name=%v %q hw=%q net=%v pid=%d where=%q children=%v depth=%d", r.Kind, r.Glob, r.Val, r.Name.Kind, r.Name.Value, r.HW, r.Net, r.PID, where, r.Children, r.Depth)
}
