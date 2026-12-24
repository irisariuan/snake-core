//go:build darwin && cgo && !ios

package worker

/*
#include <stdlib.h>
#include <sandbox.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static int confine(char **why) { return sandbox_init(kSBXProfilePureComputation, SANDBOX_NAMED, why); }
static void done(char *why) { sandbox_free_error(why); }
*/
import "C"

import "errors"

// confine asks for Apple's sandbox: sandbox_init(3) with the profile that
// takes away everything but computing. Files that are open stay so.
func confine(bool) error {
	var why *C.char
	if C.confine(&why) != 0 {
		defer C.done(why)
		return errors.New("sandbox_init: " + C.GoString(why))
	}
	return nil
}
