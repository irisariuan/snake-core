package config

import "github.com/irisariuan/snake-core/shared/config"

// Settings that the router reads too are in shared/config: which program a
// connection belongs to, how a DNS server is asked, and what HTTPS
// interception does.
type (
	App         = config.App
	AppRule     = config.AppRule
	AppSite     = config.AppSite
	MITM        = config.MITM
	ContentRule = config.ContentRule
	Resolver    = config.Resolver
)

// App rule kinds.
const (
	AppPath   = config.AppPath
	AppName   = config.AppName
	AppFolder = config.AppFolder
	AppExact  = config.AppExact
	AppDevice = config.AppDevice
)

// Content rule vocabulary.
const (
	ContentUpload   = config.ContentUpload
	ContentDownload = config.ContentDownload

	ContentURL     = config.ContentURL
	ContentHeaders = config.ContentHeaders
	ContentBody    = config.ContentBody

	ContentRecord  = config.ContentRecord
	ContentBlock   = config.ContentBlock
	ContentReplace = config.ContentReplace
)

// How a DNS server is asked (Leak.DNSProtocol).
const (
	DNSPlain     = config.DNSPlain
	DNSOverTLS   = config.DNSOverTLS
	DNSOverHTTPS = config.DNSOverHTTPS
)

// KeepAll is MITM.KeepBodies without a limit.
const KeepAll = config.KeepAll

// ParseApp parses one app rule, with or without options.
func ParseApp(raw string) (AppRule, error) { return config.ParseApp(raw) }

// CheckLeftOut checks a rule for an app that a policy leaves out.
func CheckLeftOut(raw string) error { return config.CheckLeftOut(raw) }

// ParseAppSite parses a site line for one app.
func ParseAppSite(line string) (AppSite, error) { return config.ParseAppSite(line) }

// SplitAppSites takes the site rules for one app out of rule lines.
func SplitAppSites(lines []string) (plain []string, scoped []AppSite, err error) {
	return config.SplitAppSites(lines)
}

// IsAppSite reports whether a line of site rules is for one app.
func IsAppSite(line string) bool { return config.IsAppSite(line) }

// AppSiteRule finds where the rule after the app starts.
func AppSiteRule(line string) (int, error) { return config.AppSiteRule(line) }

// AppText tells the two kinds of line that start with app[ apart.
func AppText(line string) bool { return config.AppText(line) }

// UnknownTag is the error for a tag that no app of the policy has.
func UnknownTag(tag string) error { return config.UnknownTag(tag) }

// OptionsEnd returns the length of the options an app rule starts with.
func OptionsEnd(s string) int { return config.OptionsEnd(s) }

// ChildrenEnd returns the length of the children: an app rule starts with.
func ChildrenEnd(s string) int { return config.ChildrenEnd(s) }
