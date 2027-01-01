package extension

import (
	"fmt"
	"slices"

	"github.com/irisariuan/snake-hiss/match"
)

// The questions that the person is asked, in words. The apps and the router's
// page show them in the reader's language: a change here goes there too.

// Text says what a wish allows. cloud: this device takes part in iCloud.
func (w Wish) Text(cloud bool) string {
	switch w.Kind {
	case WishStorage:
		switch {
		case !w.ICloud:
			return "Keep its own values on this device"
		case cloud:
			return "Keep its own values in your iCloud, for all your Apple devices, while the sync with iCloud is on"
		}
		return "Keep its own values. It asks for iCloud, but here they stay on this device"
	case WishShared:
		switch {
		case !w.ICloud:
			return fmt.Sprintf("Read and write the shared storage “%s” on this device", w.Name)
		case cloud:
			return fmt.Sprintf("Read and write the shared storage “%s” in your iCloud, for all your Apple devices, while the sync with iCloud is on", w.Name)
		}
		return fmt.Sprintf("Read and write the shared storage “%s”. It asks for iCloud, but here it stays on this device", w.Name)
	case WishDownload:
		if w.Every == 60 {
			return fmt.Sprintf("Have Snake fetch %s every hour", w.URL)
		}
		return fmt.Sprintf("Have Snake fetch %s every %d hours", w.URL, w.Every/60)
	case WishTimer:
		switch {
		case w.Every%60 != 0:
			return fmt.Sprintf("Run by itself every %d minutes", w.Every)
		case w.Every == 60:
			return "Run by itself every hour"
		}
		return fmt.Sprintf("Run by itself every %d hours", w.Every/60)
	case WishNetwork:
		return "Send anything it knows to " + sitesText(w.Sites)
	case WishExcept:
		return "Never to " + sitesText(w.Sites[1:])
	case WishTrigger:
		return fmt.Sprintf("Start the rules that wait for its trigger “%s”", w.Name)
	case WishTo:
		return fmt.Sprintf("Send messages to the extension “%s”", w.Name)
	case WishFrom:
		return fmt.Sprintf("Get messages from the extension “%s”", w.Name)
	}
	return ""
}

func sitesText(rule string) string {
	p, err := match.Parse(rule)
	if err == nil {
		all := p.Alternatives()
		if slices.ContainsFunc(all, func(a match.Pattern) bool { return a.Value == "**" }) {
			return "every site"
		}
		switch p.Kind {
		case match.Suffix:
			return p.Value + " and everything below it"
		case match.Exact:
			return p.Value + " only"
		case match.Subdomains:
			return "everything below " + p.Value
		case match.Keyword:
			return fmt.Sprintf("every site with “%s” in its name", p.Value)
		}
	}
	return fmt.Sprintf("every site that the rule “%s” stands for", rule)
}

// Text says what a mark means to me, a match.ExtensionKey.
func (m Mark) Text(me string) string {
	what := "the sites you visit"
	if m.What == KnowsContents {
		what = "the contents of pages you open"
	}
	if m.From == me {
		return what
	}
	return fmt.Sprintf("%s, from the extension “%s”", what, m.From)
}
