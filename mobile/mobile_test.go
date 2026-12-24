package mobile

import (
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

func TestHostApp(t *testing.T) {
	a := hostApp("com.android.chrome\t/product/app/Chrome/Chrome.apk")
	if a.ID != "com.android.chrome" || a.Path != "/product/app/Chrome/Chrome.apk" {
		t.Fatalf("got %+v", a)
	}
	if a := hostApp("com.example"); a.ID != "com.example" || a.Path != "" {
		t.Fatalf("an id alone: got %+v", a)
	}
	if a := hostApp(""); a.Known() {
		t.Fatalf("nothing known: got %+v", a)
	}
	if a := hostApp("com.example\tnot a path"); a.Path != "" {
		t.Fatalf("a path is a full path: got %+v", a)
	}

	// The rules an Android policy can hold see both.
	for rule, want := range map[string]bool{
		"id:com.android.chrome":          true,
		"/product/app":                   true,
		"/product/app/Chrome/Chrome.apk": true,
		"/system":                        false,
		"id:org.mozilla.firefox":         false,
	} {
		r, err := config.ParseApp(rule)
		if err != nil {
			t.Fatal(err)
		}
		if got := r.Match(a); got != want {
			t.Errorf("%s: matches = %v, want %v", rule, got, want)
		}
	}
}
