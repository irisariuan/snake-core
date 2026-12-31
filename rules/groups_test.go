package rules

import "testing"

// A line that is read as it was before there were groups does less than it
// says: the editor tells.
func TestOldGroupsAreTold(t *testing.T) {
	for _, line := range []string{"drop:(a.com:443|tracker)", "drop:not:(a.com/x|b)", "drop:(a.com/*|b)", "if:(a.com/x|b);then:route:c.com"} {
		if l := Check(line, Options{Mode: ModeSites, Cursor: -1}).Lines[0]; l.Warning == "" && l.Error == "" {
			t.Errorf("%s: nothing is said", line)
		}
	}
	if l := Check("drop:(a.com|b.com)", Options{Mode: ModeSites, Cursor: -1}).Lines[0]; l.Warning != "" || l.Error != "" {
		t.Error(l)
	}
}
