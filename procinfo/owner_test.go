package procinfo

import "testing"

func TestIsAppMain(t *testing.T) {
	// Paths as the macos-26 runner reported them.
	for path, want := range map[string]bool{
		"/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari":                                                                                                      true,
		"/System/Applications/TextEdit.app/Contents/MacOS/TextEdit":                                                                                                                                       true,
		"/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal":                                                                                                                             true,
		"/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/XPCServices/com.apple.Safari.SandboxBroker.xpc/Contents/MacOS/com.apple.Safari.SandboxBroker":                      false,
		"/System/Volumes/Preboot/Cryptexes/App/System/Library/StagedFrameworks/Safari/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking": false,
		"/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Versions/1/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper":                           false,
		"/Applications/Safari.app/Contents/Extensions/SafariLinkExtension.appex/Contents/MacOS/SafariLinkExtension":                                                                                       false,
		"/bin/bash":           false,
		"/usr/libexec/trustd": false,
	} {
		if got := isAppMain(path); got != want {
			t.Errorf("isAppMain(%s) = %v, want %v", path, got, want)
		}
	}
}

func TestTidy(t *testing.T) {
	for in, want := range map[string]string{
		"/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari": "/Applications/Safari.app/Contents/MacOS/Safari",
		"/System/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari":                 "/Applications/Safari.app/Contents/MacOS/Safari",
		"/System/Applications/TextEdit.app/Contents/MacOS/TextEdit":                                  "/System/Applications/TextEdit.app/Contents/MacOS/TextEdit",
		"/System/Volumes/Preboot/Cryptexes/App/usr/libexec/SafariLaunchAgent":                        "/System/Volumes/Preboot/Cryptexes/App/usr/libexec/SafariLaunchAgent",
	} {
		if got := tidy(in); got != want {
			t.Errorf("tidy(%s) = %s, want %s", in, got, want)
		}
	}
}
