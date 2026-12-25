//go:build darwin && cgo && !ios

package worker

/*
#include <dlfcn.h>
#include <errno.h>
#include <sandbox.h>
#include <sys/stat.h>
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static int confine(char **why) { return sandbox_init("(version 1)(deny default)", 0, why); }
static void done(char *why) { sandbox_free_error(why); }

// ready loads what reads a profile, which macOS else does at the first one:
// too late, as by then there are no files.
static void ready(void) { dlopen("/usr/lib/libsandbox.1.dylib", RTLD_NOW); }

// loose says whether the process still sees the root directory. No file is
// opened for that: the limit for them is 0 by now.
static int loose(void) {
	struct stat s;
	return stat("/", &s) == 0 || errno != EPERM;
}
*/
import "C"

import "errors"

// confine asks for Apple's sandbox, with a profile that takes away everything
// but computing. Files that are open stay so.
//
// The named profile for this, kSBXProfilePureComputation, is no way any more:
// macOS kills a process built with the SDK of macOS 27 that asks for it
// (sandbox_init(3)). A profile as text is not in Apple's documents, though
// browsers build on it, so whether it holds is looked at too.
func confine(bool) error {
	var why *C.char
	if C.confine(&why) != 0 {
		if why == nil {
			return errors.New("sandbox_init failed")
		}
		defer C.done(why)
		return errors.New("sandbox_init: " + C.GoString(why))
	}
	if C.loose() != 0 {
		return errors.New("the sandbox does not hold")
	}
	return nil
}

// prepare comes before anything is taken away.
func prepare() { C.ready() }
