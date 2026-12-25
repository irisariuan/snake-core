package config

import (
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/content"
)

// Content rule vocabulary, the router's (its policies' "content").
const (
	ContentUpload   = "upload"   // what the app sends
	ContentDownload = "download" // what the site answers

	ContentURL     = "url"     // the request's address: https://host/path?query (upload only)
	ContentHeaders = "headers" // each header as a line "name: value" (name in lower case)
	ContentBody    = "body"    // the body, decompressed

	ContentRecord  = "record"  // note the match (live viewer, counters)
	ContentBlock   = "block"   // cut the request or response
	ContentReplace = "replace" // put Replace in place of every match
)

// Limits of content rules.
const (
	MaxContentRules   = 64
	MaxContentPattern = 1024
	maxContentReplace = 64 << 10
)

// ContentRule matches the content of intercepted connections (MITM). All
// rules that cover a message apply, in their order.
type ContentRule struct {
	Name     string `json:"name,omitempty"`
	Disabled bool   `json:"disabled,omitempty"`
	// Sites limits the rule to these names, written as in MITM.Domains
	// ("example.com" with its subdomains, "*", "!name"), each optionally
	// with a path: "example.com/shop" is that path and everything below
	// it, "example.com/shop*" every path starting so, "*/api" the path on
	// every site, "!example.com/shop/private" leaves that part out. Paths
	// are case-sensitive and compared without the query. Empty: every
	// intercepted site.
	Sites []string `json:"sites,omitempty"`
	// Apps limits it to these apps (AppRule). Empty: every app.
	Apps      []string `json:"apps,omitempty"`
	Direction string   `json:"direction"` // ContentUpload or ContentDownload
	Where     string   `json:"where"`     // ContentURL, ContentHeaders or ContentBody
	// Pattern is plain text (matched without regard to case) or, with
	// Regex, a regular expression (RE2 syntax, as Go's regexp).
	Pattern string `json:"pattern"`
	Regex   bool   `json:"regex,omitempty"`
	Action  string `json:"action"` // ContentRecord (also ""), ContentBlock or ContentReplace
	// Replace is what ContentReplace puts in place of a match. With
	// Regex, $1 or ${name} stand for the pattern's groups.
	Replace string `json:"replace,omitempty"`
}

// Regexp returns the rule's pattern as a regular expression.
func (r ContentRule) Regexp() (*regexp.Regexp, error) { return content.Regexp(r.Pattern, r.Regex) }

// AppRules returns the rules of Apps.
func (r ContentRule) AppRules() ([]AppRule, error) {
	var out []AppRule
	for _, a := range r.Apps {
		p, err := ParseApp(a)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// Covers reports whether the rule can apply to a site: to some request
// to it, whatever the path. Known before the connection is decrypted.
func (r ContentRule) Covers(name string) bool { return content.Covers(r.Sites, name) }

// CoversPath reports whether the rule applies to a request to a site
// with this path (as in the request, without the query).
func (r ContentRule) CoversPath(name, path string) bool {
	return content.CoversPath(r.Sites, name, path)
}

// contentSite checks an entry of ContentRule.Sites and writes it as it is
// compared; "": it was empty. The path keeps its case. A pasted address
// loses its scheme, query and fragment, and only a path ("/api") stands for
// every site.
func contentSite(entry string) (string, error) {
	s, not := strings.CutPrefix(strings.TrimSpace(entry), "!")
	s = strings.TrimSpace(s)
	if s == "" && !not {
		return "", nil
	}
	if i := strings.Index(s, "://"); i >= 0 && !strings.Contains(s[:i], "/") {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	_, host, path := content.SplitSite(s)
	if host == "" && path != "" {
		host = MITMAll
	}
	host, err := mitmDomain(host)
	if err != nil || host == "" {
		return "", fmt.Errorf("%q is not the name of a site", entry)
	}
	for len(path) > 1 && strings.HasSuffix(path, "/") {
		path = path[:len(path)-1]
	}
	if path == "/" || path == "/*" {
		path = ""
	}
	if len(path) > 512 || strings.ContainsAny(path, " \t\r\n\x00") {
		return "", fmt.Errorf("%q: the path is too long or has spaces in it", entry)
	}
	if not {
		if host == MITMAll && path == "" {
			return "", fmt.Errorf("%q leaves out every site", entry)
		}
		host = "!" + host
	}
	return host + path, nil
}

// contentRules checks rules and gives them as they are compared.
func contentRules(rules []ContentRule) ([]ContentRule, error) {
	if len(rules) > MaxContentRules {
		return nil, fmt.Errorf("HTTPS interception: more than %d content rules", MaxContentRules)
	}
	rules = append([]ContentRule(nil), rules...)
	for i := range rules {
		if err := rules[i].validate(); err != nil {
			return nil, fmt.Errorf("content rule %d: %w", i+1, err)
		}
	}
	return rules, nil
}

// SameContent reports whether two lists of rules say the same.
func SameContent(a, b []ContentRule) bool {
	return slices.EqualFunc(a, b, ContentRule.same)
}

func (r ContentRule) same(o ContentRule) bool {
	if !slices.Equal(r.Sites, o.Sites) || !slices.Equal(r.Apps, o.Apps) {
		return false
	}
	r.Sites, r.Apps, o.Sites, o.Apps = nil, nil, nil, nil
	return reflect.DeepEqual(r, o)
}

func (r *ContentRule) validate() error {
	r.Name = strings.TrimSpace(r.Name)
	switch r.Direction {
	case ContentUpload, ContentDownload:
	default:
		return fmt.Errorf("direction %q: want upload or download", r.Direction)
	}
	switch r.Where {
	case ContentHeaders, ContentBody:
	case ContentURL:
		if r.Direction == ContentDownload {
			return fmt.Errorf("the address belongs to what the app sends, not to the answer")
		}
	default:
		return fmt.Errorf("where %q: want url, headers or body", r.Where)
	}
	switch r.Action {
	case "":
		r.Action = ContentRecord
	case ContentRecord, ContentBlock, ContentReplace:
	default:
		return fmt.Errorf("action %q: want record, block or replace", r.Action)
	}
	if r.Pattern == "" {
		return fmt.Errorf("it has no text to look for")
	}
	if len(r.Pattern) > MaxContentPattern {
		return fmt.Errorf("the text to look for is longer than %d characters", MaxContentPattern)
	}
	re, err := r.Regexp()
	if err != nil {
		return fmt.Errorf("the regular expression: %w", err)
	}
	if re.MatchString("") {
		return fmt.Errorf("the regular expression matches the empty text")
	}
	if len(r.Replace) > maxContentReplace {
		return fmt.Errorf("the replacement is longer than 64 KB")
	}
	var sites []string
	for _, s := range r.Sites {
		if s, err = contentSite(s); err != nil {
			return err
		}
		if s != "" {
			sites = append(sites, s)
		}
	}
	r.Sites = sites
	_, err = r.AppRules()
	return err
}
