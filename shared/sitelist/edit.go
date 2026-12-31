package sitelist

import (
	"cmp"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/net/http/httpguts"

	"github.com/irisariuan/snake-core/shared/content"
	"github.com/irisariuan/snake-core/shared/match"
)

// More commands, and what every command can have:
//
//	append:example.com;body:<script src="/x.js"></script>
//	header[in=upload]:example.com;set:"User-Agent: Test"
//	header[in=download]:example.com;add:"Access-Control-Allow-Origin: *"
//	header:example.com;delete:Cookie
//	rewrite:example.com/v1;to:/v2
//	rewrite:example.com/v1;to:example.net/v2
//	slow[delay=2s;speed=50KB]:example.com/video
//	replace:example.com;field:user.name;to:Bob
//	remove:example.com;field:ads
//	append:example.com;field:user.tags;value:new
//	drop[method=POST]:example.com/api
//	record[status=4xx]:example.com
//	extension:example.com;run:NAME
//	extension[onfail=block;in=upload]:example.com/api;run:NAME
//
// method= and status= say for which requests, by how they were sent and by
// what the site answered: a line with a status is about the answer. fake: has
// its own status=, the one it answers with.
//
//	drop[param="id=1"]:example.com
//	replace[param=debug;reqheader="X-Test: 1"]:example.com;text:old;to:new
//	remove[respheader="Content-Type: text/html*"]:example.com;text:old
//
// param= is for a parameter behind the ? of the address, reqheader= for a header
// of the request and respheader= for one of the answer, which makes the line one
// about the answer, as status= does. Without a value any will do. Capital
// letters count, but not in the name of a header, and * is any text. A line with
// several is for requests that have all of them. They go by what the app and the
// site sent, whatever other lines made of it.
//
// header: is for what the device sends, unless in= or status= says otherwise.
// append: is for what the site sends, as replace: is. slow: waits before the
// request goes on, and passes both bodies on at the speed.
//
// part=message has append: and ;field: change the messages of a WebSocket.
//
// rewrite: asks the same site for another path: /v1 becomes /v2 and /v1/a
// becomes /v2/a, with the query as it was. Without a path the new one goes in
// front of every path. With * at the end of both it is for every path that
// begins so: /v1* and /v2* make /v2x of /v1x. Which line is for a request, this
// one or another, goes by the path that the app asked for.
//
// With a site in front of the new path the request goes there instead, through
// the tunnel of the connection to the first site (with its policy's kill switch
// and resolver), or if that has none as the app's own connection there would,
// and not at all if the policies block that site. It has to
// prove who it is. Cookies and other headers that let the app in at the first
// site are not sent, but for what a header: line adds. The other site cannot set
// cookies or keep anything else for the first one. Contents are not changed: a
// link in a page goes where it says.
//
// extension: has an extension of the person's (package extension) look at each
// request and each answer, before the other lines do. It can change or block
// them, or answer in the site's place. One that fails changes nothing, or
// blocks with onfail=block.
//
// ;field: in place of ;text: is for JSON, see content.Field. What stands
// behind ;to: and ;value: is JSON if it can be read as such, else a text:
// 5 is a number, Bob is a text, and so is "5": in quotation marks only an
// object or a list is JSON, as '{"a":1}'. A name with a dot in it has marks of
// its own: ;field:'"a.b".c'. append: puts the value at the end of
// a list, or adds the field where there is none. Not changed is a document over
// 1 MB, one that is no valid JSON, a part of one (Content-Range), one with more
// than 10,000 such places, and an answer when many large ones come at once. An
// empty body stays empty, also with append:. Nor is it changed if more than
// 2 MB would come in.
//
// In a body or a WebSocket message of Protobuf, with gRPC, ;field: goes by the
// numbers of the fields: ;field:1.2 is field 2 in every field 1, 1[0].2 that in
// the first field 1 only, and * is any field. It takes a text, a number or true
// and false, not an object or a list, and does not change a field to another
// kind. append: adds one more such field. ;text: does not look into Protobuf.
//
// A request whose app gives up during the delay is not sent, but over HTTP/1.1
// one with more than 64 KB of body still is, or one that a ;field: line is for.

const (
	appendTo  = "append"
	header    = "header"
	rewrite   = "rewrite"
	slow      = "slow"
	extension = "extension"
)

const (
	textKey  = "text"
	fieldKey = "field"
	runKey   = "run"
)

// edits: a command that does something else than look for a text.
func edits(verb string) bool {
	return verb == appendTo || verb == header || verb == rewrite || verb == slow || verb == extension
}

// keys are what can stand behind the site first.
func keys(verb string) []string {
	switch verb {
	case replace, remove:
		return []string{textKey, fieldKey}
	case appendTo:
		return []string{"body", fieldKey}
	case header:
		return []string{content.SetHeader, content.AddHeader, content.DeleteHeader}
	case extension:
		return []string{runKey}
	case rewrite:
		return []string{"to"}
	case slow:
		return nil
	}
	return []string{textKey}
}

// second is what can stand behind the first part, or in its place (fake:).
func (p *Parts) second() string {
	switch {
	case p.Verb == fake:
		return "body"
	case p.Verb == replace && p.HasText:
		return "to"
	case p.Verb == appendTo && p.By == fieldKey:
		return "value"
	}
	return ""
}

var conditions = []string{"method", "status", "param", "reqheader", "respheader"}

// repeats are the options that say something more each time.
var repeats = map[string]bool{"header": true, "param": true, "reqheader": true, "respheader": true}

// optionsOf are the options of a command.
func optionsOf(verb string) []string {
	switch verb {
	case fake:
		return []string{"status", "type", "header", "method", "param", "reqheader", "delay", "vars", "as", "part", "regex", "app"}
	case appendTo:
		return slices.Concat([]string{"in", "part"}, conditions, []string{"app"})
	case header:
		return slices.Concat([]string{"in"}, conditions, []string{"app"})
	case rewrite:
		return []string{"method", "param", "reqheader", "app"}
	case extension:
		return slices.Concat([]string{"onfail", "in", "part"}, conditions, []string{"app"})
	case slow:
		return slices.Concat([]string{"delay", "speed", "in"}, conditions, []string{"app"})
	}
	return slices.Concat([]string{"in", "part", "regex"}, conditions, []string{"app"})
}

var (
	errPartAppend  = errors.New("behind the site goes ;body: with the text to add, or ;field: and then ;value:, as in append:example.com;body:text")
	errPartHeader  = errors.New("behind the site goes ;set:, ;add: or ;delete: with a header, as in header:example.com;set:\"User-Agent: Test\"")
	errPartRewrite = errors.New("behind the site goes ;to: with the new path, as in rewrite:example.com/v1;to:/v2")
	errToPath      = errors.New("write the new path as in rewrite:example.com/v1;to:/v2: what is behind ? stays the same, and it has no spaces, no // and no ..")
	errToSite      = errors.New("behind ;to: goes a path, as in ;to:/v2, or another site with its path, as in ;to:example.net/v2, without a port")
	errToStar      = errors.New("end both paths in the same way, with * or without, as in rewrite:example.com/v1*;to:/v2*")
	errToStars     = errors.New("the new path has the same * and ** as the old one, in the same order, or none, as in rewrite:example.com/a/*/b;to:/c/*/d")
	errToSame      = errors.New("the new path is the same as the old one")
	errRunPart     = errors.New("an extension gets whole requests and answers: only part=message can stand here, for the messages of a WebSocket")
	errPartSlow    = errors.New("nothing goes behind the site: the options say how slow, as in slow[delay=2s;speed=50KB]:example.com")
	errPartRun     = errors.New("behind the site goes ;run: with the name of an extension, as in extension:example.com;run:NAME")
	errNoAdd       = errors.New("write the text to add, as in append:example.com;body:text")
	errNoField     = errors.New("write the field, as in replace:example.com;field:user.name;to:Bob")
	errNoValue     = errors.New("say what to add, as in append:example.com;field:user.tags;value:new")
	errFieldTo     = errors.New("say what to put in the field, as in replace:example.com;field:user.name;to:Bob, or use remove:")
	errFieldOpt    = errors.New("regex= does not go with a field")
	errEditPart    = errors.New("part must be body or message here")
	errAllGone     = errors.New("$ is the whole document: name a field of it")
	errSetHeader   = errors.New("write the header with its value, as in header:example.com;set:\"User-Agent: Test\"")
	errDelHeader   = errors.New("write only the name of the header, as in header:example.com;delete:Cookie")
	errStatusIs    = errors.New("status must be like 404, 4xx or 400-499")
	errStatusUp    = errors.New("a request goes out before the site answers: status= goes with in=download")
	errStatusDown  = errors.New("respheader= is about the answer: a request goes out before the site answers")
	errCondParam   = errors.New("write a parameter as in param=\"id=1\", or only its name")
	errCondAnd     = errors.New("one parameter each, as in drop[param=\"id=1\";param=\"lang=en\"]:example.com, and * for an & in a value")
	errCondPercent = errors.New("write the parameter as it reads: a space, not %20")
	errCondStar    = errors.New("* stands for any text only in the value, not in the name")
	errCondValue   = errors.New("a header has no line breaks or other control characters in its value")
	errCondHeader  = errors.New("write a header as in reqheader=\"X-Test: 1\", or only its name")
	errCondHost    = errors.New("the header Host is the site: write it behind the command")
	errCondConn    = errors.New("this header is only about the connection: a line cannot go by it")
	errSpeed       = errors.New("speed must be like 50KB or 2Mbit a second, from 100B to 1GB")
	errNoPace      = errors.New("say how slow, as in slow[delay=2s]:example.com or slow[speed=50KB]:example.com")
)

const (
	answerHeader = "sites send this header, apps do not: write header[in=download]"
	noJSONValue  = "the value is not valid JSON, so it is put there as a text"
)

var (
	pathEscape = regexp.MustCompile(`\\[.*$\[\]]`)
	statusRe   = regexp.MustCompile(`^([1-5])xx$|^([1-5]\d\d)(?:\s*-\s*([1-5]\d\d))?$`)
	percentRe  = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
	fileRe     = regexp.MustCompile(`\.(?:html?|php|aspx?|jsp|js|css|json|xml|txt|png|jpe?g|gif|svg|webp|ico)$`)
	speedRe    = regexp.MustCompile(`^(\d{1,9}(?:\.\d{1,3})?)\s*(b|kb|mb|gb|kbit|mbit|gbit|kbps|mbps|gbps)(?:/s)?$`)
)

// readMethods adds the methods in v to those there are.
func readMethods(have []string, v string) ([]string, error) {
	for _, m := range strings.Split(v, ",") {
		if m = strings.ToUpper(strings.TrimSpace(m)); !httpguts.ValidHeaderFieldName(m) {
			return nil, errMethod
		}
		if !slices.Contains(have, m) {
			have = append(have, m)
		}
	}
	return have, nil
}

// readCondition reads name=value, or with sep ':' the header "Name: value".
func readCondition(v string, sep byte) (c content.Condition, err error) {
	name, value, found := strings.Cut(v, string(sep))
	if sep == ':' {
		name = strings.TrimSpace(name)
		if !httpguts.ValidHeaderFieldName(name) {
			return c, errCondHeader
		}
		switch name = http.CanonicalHeaderKey(name); name {
		case "Host":
			return c, errCondHost
		case "Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection", "Te", "Trailer", "Transfer-Encoding", "Upgrade":
			return c, errCondConn // HTTP/2 has none of them
		}
		value = strings.TrimSpace(value)
		if !httpguts.ValidHeaderFieldValue(value) {
			return c, errCondValue
		}
	} else {
		switch {
		case strings.Contains(v, "&"):
			return c, errCondAnd
		case name == "" || name[0] == '?' || strings.TrimSpace(name) != name || strings.TrimSpace(value) != value || strings.ContainsFunc(v, unicode.IsControl):
			return c, errCondParam
		case percentRe.MatchString(v):
			return c, errCondPercent
		}
	}
	if strings.Contains(name, "*") {
		return c, errCondStar
	}
	if c.Name = name; found {
		c.Value = &value
	}
	return c, nil
}

func readStatuses(have []content.Range, v string) ([]content.Range, error) {
	for _, s := range strings.Split(v, ",") {
		m := statusRe.FindStringSubmatch(strings.ToLower(strings.TrimSpace(s)))
		if m == nil {
			return nil, errStatusIs
		}
		var r content.Range
		if m[1] != "" {
			n, _ := strconv.Atoi(m[1])
			r = content.Range{From: n * 100, To: n*100 + 99}
		} else {
			r.From, _ = strconv.Atoi(m[2])
			if r.To = r.From; m[3] != "" {
				r.To, _ = strconv.Atoi(m[3])
			}
		}
		if r.To < r.From {
			return nil, errStatusIs
		}
		have = append(have, r)
	}
	return have, nil
}

// readSpeed returns bytes a second.
func readSpeed(v string) (int64, error) {
	m := speedRe.FindStringSubmatch(strings.ToLower(v))
	if m == nil {
		return 0, errSpeed
	}
	n, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0, errSpeed
	}
	switch m[2][0] {
	case 'k':
		n *= 1e3
	case 'm':
		n *= 1e6
	case 'g':
		n *= 1e9
	}
	if strings.HasSuffix(m[2], "bit") || strings.HasSuffix(m[2], "bps") {
		n /= 8
	}
	if n < 100 || n > 1e9 {
		return 0, errSpeed
	}
	return int64(n), nil
}

func readDelay(v string) (time.Duration, error) {
	d, err := time.ParseDuration(strings.ToLower(v))
	if err != nil || d < 0 || d > maxDelay {
		return 0, errDelay
	}
	return d, nil
}

// edit makes rules of a line with append:, header:, rewrite:, slow: or ;field:, from
// what they have in common, r, and their values. warning is about the line.
func (t cutLine) edit(r content.Rule, o options, text, with string) (rules []content.Rule, warning string, err error) {
	in := o.in
	switch {
	case o.regex:
		return nil, "", errFieldOpt // no other line gets here with it
	case o.part != "" && o.part != content.Body && o.part != content.InMessage:
		return nil, "", errEditPart
	case len(with) > maxReplace || len(text) > maxReplace:
		return nil, "", errTooLong
	}
	if r.Where = content.Body; o.part != "" {
		r.Where = o.part
	}
	r.Name = strings.TrimSpace(t.Where.in(t.line)) // for the live traffic
	either := content.Download                     // without in=
	switch {
	case t.Verb == slow:
		if o.fake.Delay == 0 && o.speed == 0 {
			return nil, "", errNoPace
		}
		r.Action, r.Where = content.Slow, content.Whole
		pace := content.Pace{Delay: o.fake.Delay, Rate: o.speed}
		if r.Slow = &pace; in != "" || r.OfAnswer() {
			break
		}
		up := r
		up.Direction, r.Direction = content.Upload, content.Download
		if rules = append(rules, up); o.speed > 0 {
			r.Slow = &content.Pace{Rate: o.speed} // it has waited
			rules = append(rules, r)
		}
		return rules, "", nil
	case t.Verb == rewrite:
		if !t.HasText {
			return nil, "", errPartRewrite
		}
		site, text, err := cutSite(text)
		if err != nil {
			return nil, "", err
		}
		into, err := cleanPath(text)
		_, old := splitPath(t.Where.in(t.line))
		if err != nil || unclearPath(text, into) {
			return nil, "", errToPath
		}
		old, end := oneStar(old), oneStar(text)
		inner, to := stars(old), stars(end)
		// Of /v1* and /v2/* the names behind would run into each other.
		if star := strings.HasSuffix(old, "*"); star != strings.HasSuffix(end, "*") || strings.HasSuffix(old, "/*") != strings.HasSuffix(end, "/*") ||
			slashStar(old) || slashStar(end) || (star || len(inner) > 0) && strings.Contains(strings.ToLower(old), "%2f") {
			return nil, "", errToStar
		} else if len(to) > 0 && !slices.Equal(inner, to) {
			return nil, "", errToStars
		} else if star { // cleanPath leaves out /*
			r.Path, into = cmp.Or(r.Path, "/*"), cmp.Or(into, "/*")
		}
		if into == r.Path && site == "" {
			return nil, "", errToSame
		}
		r.Site, r.Name = site, r.Name+" → "+site+text
		r.Action, r.Where, r.Direction, r.Into = content.Replace, content.URL, content.Upload, &into
		return []content.Rule{r}, "", nil
	case t.Verb == extension:
		if !t.HasText {
			return nil, "", errPartRun
		}
		if err := match.CheckExtensionName(text); err != nil {
			return nil, "", err
		}
		r.Action, r.Where, r.Name = content.Extension, content.Whole, text
		r.Run = &content.Run{Name: text, Block: o.block, Only: in != "" || r.OfAnswer()}
		switch o.part {
		case "":
		case content.InMessage:
			r.Where, r.Run.Only = content.InMessage, true
			if in != "" {
				break
			}
			up := r
			up.Direction, r.Direction = content.Upload, content.Download
			return []content.Rule{up, r}, "", nil
		default:
			return nil, "", errRunPart
		}
		if r.Run.Only {
			break
		}
		up := r
		up.Direction, r.Direction = content.Upload, content.Download
		return []content.Rule{up, r}, "", nil
	case t.Verb == header:
		if !t.HasText {
			return nil, "", errPartHeader
		}
		e := content.HeaderEdit{Do: t.By, Name: text}
		if t.By == content.DeleteHeader {
			if strings.Contains(text, ":") || text == "" {
				return nil, "", errDelHeader
			}
		} else {
			name, value, ok := strings.Cut(text, ":")
			if e.Name, e.Value = strings.TrimSpace(name), strings.TrimSpace(value); !ok || e.Name == "" {
				return nil, "", errSetHeader
			}
		}
		if err := e.Check(); err != nil {
			return nil, "", err
		}
		r.Action, r.Where, r.Header, r.Name = content.Header, content.Headers, &e, e.Name
		either = content.Upload
		if in == "" && !r.OfAnswer() && answers(e.Name) {
			warning = answerHeader
		}
	case t.By == fieldKey:
		f, err := content.ParseField(text)
		switch {
		case text == "":
			return nil, "", errNoField
		case err != nil:
			return nil, "", err
		case pathEscape.MatchString(t.Text.in(t.line)):
			return nil, "", content.ErrField // a name with such a character is quoted
		case t.Verb == remove && len(f) == 0:
			return nil, "", errAllGone
		case t.Verb == replace && t.With.From == t.With.To:
			return nil, "", errFieldTo
		case t.Verb == appendTo && t.With.From == t.With.To:
			return nil, "", errNoValue
		}
		r.Field, r.Action, r.Remove, r.Name = &f, content.Replace, t.Verb == remove, text
		if !r.Remove {
			r.Replace = content.JSONValue(with, quoteMark(t.With.in(t.line)[0]))
			if v := strings.TrimSpace(with); v != "" && (v[0] == '{' || v[0] == '[') && r.Replace[0] == '"' {
				warning = noJSONValue
			}
		}
		if t.Verb == appendTo {
			r.Action = content.Append
		}
	default: // append: with a text
		switch {
		case t.By != "body":
			return nil, "", errPartAppend
		case text == "":
			return nil, "", errNoAdd
		}
		r.Action, r.Replace = content.Append, text
	}
	if r.OfAnswer() {
		either = content.Download
	}
	if r.Direction = in; in == "" {
		r.Direction = either
	}
	return []content.Rule{r}, warning, nil
}

// oneStar writes ** at the end of a path as *: it means the same there.
func oneStar(path string) string {
	if strings.HasSuffix(path, "**") {
		return path[:len(path)-1]
	}
	return path
}

// slashStar: a * at the end with a slash behind it, which would get lost.
func slashStar(path string) bool {
	return strings.HasSuffix(path, "/") && strings.HasSuffix(strings.TrimRight(path, "/"), "*")
}

// stars are those of a path, but for one at its end.
func stars(path string) (out []string) {
	for i, s := range content.StarParts(strings.TrimRight(path, "*")) {
		if i%2 == 1 {
			out = append(out, s)
		}
	}
	return out
}

// cutSite cuts another site off what stands behind ;to:. "": there is none.
func cutSite(to string) (site, path string, err error) {
	if to == "" || to[0] == '/' || to[0] == '?' {
		return "", to, nil
	}
	if len(to) > 8 && strings.EqualFold(to[:8], "https://") {
		to = to[8:]
	}
	end := strings.IndexAny(to, "/?#")
	if end < 0 {
		end = len(to)
	}
	site, ok := match.ParseSite(to[:end])
	// Forgotten was the / in front of new.html.
	if !ok || fileRe.MatchString(site) {
		return "", "", errToSite
	}
	return site, cmp.Or(to[end:], "/"), nil
}

// unclearPath: a new path that a site could read in another way than the person
// meant it, or that looks like another site.
func unclearPath(written, path string) bool {
	return strings.Contains(strings.ToLower(written), "%2f") || strings.Contains(written, "//") || strings.Contains(path, "//") ||
		slices.ContainsFunc(strings.Split(strings.TrimSuffix(path, "*"), "/"), func(s string) bool { return s == "." || s == ".." })
}

// answers: only answers have this header.
func answers(name string) bool {
	name = strings.ToLower(name)
	return strings.HasPrefix(name, "access-control-allow-") || strings.HasPrefix(name, "access-control-expose-") ||
		slices.Contains([]string{"set-cookie", "content-security-policy", "content-security-policy-report-only", "x-frame-options", "strict-transport-security",
			"location", "etag", "last-modified", "server", "www-authenticate", "retry-after", "vary", "age", "expires", "x-content-type-options",
			"referrer-policy", "permissions-policy", "cross-origin-opener-policy", "cross-origin-embedder-policy", "cross-origin-resource-policy"}, name)
}
