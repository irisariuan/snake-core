// Copyright 2025 The libquickjs-go Authors. All rights reserved.
// Use of the source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package libquickjs // import "modernc.org/libquickjs"

import (
	"math"
	"unsafe"

	"modernc.org/libc"
	ctime "modernc.org/libc/time"
)

func __putenv(*libc.TLS, uintptr) {
	panic(todo(""))
}

func ___p__environ(*libc.TLS) uintptr {
	panic(todo(""))
}

func _tmpfile(*libc.TLS) uintptr {
	panic(todo(""))
}

func _feof(*libc.TLS, uintptr) int32 {
	panic(todo(""))
}

func _clearerr(*libc.TLS, uintptr) {
	panic(todo(""))
}

func __get_osfhandle(*libc.TLS, int32) uintptr {
	panic(todo(""))
}

func _signal(*libc.TLS, int32, uintptr) {
	panic(todo(""))
}

func _WaitForMultipleObjects(*libc.TLS, uint32, uintptr, int32, uint32) TDWORD {
	panic(todo(""))
}

func __utime64(*libc.TLS, uintptr, uintptr) int32 {
	panic(todo(""))
}

func __fullpath(*libc.TLS, uintptr, uintptr, Size_t) int32 {
	panic(todo(""))
}

func _pthread_attr_setdetachstate(*libc.TLS, uintptr, int32) {
	panic(todo(""))
}

func _mkdir0(*libc.TLS, uintptr, uint16) int32 {
	panic(todo(""))
}

// Newer llvm-mingw (UCRT) headers resolve these to the time64 / non-suffixed
// spellings that older toolchains did not emit; forward them to libc so the
// windows cross-build stays toolchain-version independent.
func __utime(tls *libc.TLS, filename, times uintptr) int32 {
	return libc.Xutime(tls, filename, times)
}

// The UCRT headers make time_t 64-bit, so the toolchain emits the time64
// spellings, which take mingw's struct _timespec64: a 64-bit tv_sec and a
// 32-bit tv_nsec at offset 8. libc's struct timespec is the same on
// windows/{amd64,arm64}, but on windows/386 its tv_sec is 32-bit and tv_nsec
// is at offset 4. Passing the pointer on there made js_atomics_wait drop the
// fraction of a second from its deadline, so an Atomics.wait shorter than a
// second timed out at once, and made get_clock_ms read garbage. Copy the
// values between the two layouts instead.

func _clock_gettime64(tls *libc.TLS, clkID int32, tp uintptr) int32 {
	const sz = int(unsafe.Sizeof(libc.Timespec{}))
	bp := tls.Alloc(sz)
	defer tls.Free(sz)
	r := libc.Xclock_gettime(tls, clkID, bp)
	if r == 0 {
		ts := (*libc.Timespec)(unsafe.Pointer(bp))
		*(*int64)(unsafe.Pointer(tp)) = int64(ts.Ftv_sec)
		*(*int32)(unsafe.Pointer(tp + 8)) = ts.Ftv_nsec
	}
	return r
}

func _pthread_cond_timedwait64(tls *libc.TLS, cond, mutex, abstime uintptr) int32 {
	const sz = int(unsafe.Sizeof(libc.Timespec{}))
	bp := tls.Alloc(sz)
	defer tls.Free(sz)
	ts := (*libc.Timespec)(unsafe.Pointer(bp))
	sec := *(*int64)(unsafe.Pointer(abstime))
	ts.Ftv_sec = ctime.Time_t(sec)
	if int64(ts.Ftv_sec) != sec {
		// Out of the range of windows/386's 32-bit time_t, which a long
		// Atomics.wait timeout reaches.
		ts.Ftv_sec = math.MaxInt32
		if sec < 0 {
			ts.Ftv_sec = math.MinInt32
		}
	}
	ts.Ftv_nsec = *(*int32)(unsafe.Pointer(abstime + 8))
	return libc.Xpthread_cond_timedwait(tls, cond, mutex, bp)
}
