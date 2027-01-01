package ask

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/extension"
	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/ruleset"
)

func number(n float64) []*hiss.Value { return []*hiss.Value{{Kind: hiss.Number, Num: n}} }

// An answer counts for the same connection and the same values, and several who ask at
// the same time share one question. Triggers go to one of them.
func TestKept(t *testing.T) {
	var s Kept
	var calls atomic.Int32
	q := &hiss.Call{Extension: "Kids", Function: "over", Given: number(5)}
	c := extension.Connection{Names: []string{"a.example"}}
	if !s.Told(q, c).Failed {
		t.Error("nobody to ask, and an answer")
	}
	s.SetFunctions(func(name, function string, _ extension.Connection, args []extension.Given) (extension.Called, error) {
		calls.Add(1)
		time.Sleep(20 * time.Millisecond)
		return extension.Called{Value: *args[0]}, nil
	})
	s.Set(func(string, extension.Connection) (extension.Verdict, error) {
		time.Sleep(20 * time.Millisecond)
		return extension.Verdict{Yes: true, Starts: []extension.Start{{Trigger: "done"}}}, nil
	})
	if _, starts := s.Says("Kids", c, false); len(starts) > 0 {
		t.Error("a look starts something")
	}
	var all sync.WaitGroup
	var starts atomic.Int32
	for range 8 {
		all.Go(func() {
			if a := s.Told(q, c); a.Failed || a.Value.Num != 5 {
				t.Errorf("%+v", a)
			}
			says, started := s.Says("Kids", c, true)
			if starts.Add(int32(len(started))); !says.Yes {
				t.Errorf("%+v", says)
			}
		})
	}
	all.Wait()
	if calls.Load() != 1 || starts.Load() != 1 {
		t.Error(calls.Load(), "calls,", starts.Load(), "starts")
	}
	s.Told(&hiss.Call{Extension: "Kids", Function: "over", Given: number(6)}, c)
	c.Names = []string{"b.example"}
	s.Told(q, c)
	s.Forget()
	s.Told(q, c)
	if calls.Load() != 4 {
		t.Error(calls.Load(), "calls")
	}
}

// There is an end to the questions about one connection, by their number and by time.
func TestAllEnds(t *testing.T) {
	d, errs := ruleset.CompileHissWith([]string{"@rules 2.1\nuse over from extension \"Kids\"\na.example and over(1|2|3|4|5|6|7|8|9|10|11|12|13|14|15|16|17|18|19|20) -> drop"}, nil,
		func(string) ([]*hiss.Declared, bool) {
			one, _ := hiss.Declare("over(n: number[]): boolean", false)
			return []*hiss.Declared{one}, true
		})
	if len(errs)+len(d.Set().OnSave) > 0 {
		t.Fatal(errs, d.Set().OnSave)
	}
	ask := func(takes time.Duration) (n int) {
		f := ruleset.Flow{Names: []string{"a.example"}}
		All(func(s *ruleset.Said) { f.Extensions = s; ruleset.Match(1, []*ruleset.Rules{d}, f) },
			func() extension.Connection { return extension.Connection{} },
			Now{Function: func(string, string, extension.Connection, []extension.Given) (extension.Called, error) {
				n++
				time.Sleep(takes)
				return extension.Called{Value: hiss.Yes(false)}, nil
			}}, nil)
		return n
	}
	if n := ask(0); n != ruleset.MaxAsks {
		t.Error(n, "questions")
	}
	if n := ask(Time/2 + time.Millisecond); n != 2 {
		t.Error(n, "questions that take long")
	}
}
