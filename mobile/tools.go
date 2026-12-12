//go:build tools

package mobile

// gomobile needs this package among the module's dependencies to build
// the library for Android and iPhone (scripts/build-android.sh).
import _ "golang.org/x/mobile/bind"
