package routertest

import (
	"crypto/rand"
	"encoding/json"
	"net/http"

	"github.com/irisariuan/snake-core/shared/follow"
)

// following is what the stand-in answers to devices that follow it.
type following struct {
	state    string
	policies follow.Policies
	session  string
	seq      map[string]int64
	turn     follow.Turn
	asked    int
}

// SetFollow sets what a device that asks to follow gets: state (follow.OK,
// Waiting or Refused) and, when it is OK, the policies.
func (f *Fake) SetFollow(state string, p follow.Policies) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.follow.state, f.follow.policies = state, p
}

// ForgetSession has the stand-in start a new session, as a router that
// restarted does.
func (f *Fake) ForgetSession() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.follow.session, f.follow.seq = "", nil
}

// Followed returns the policies as devices changed them, and how many
// requests came.
func (f *Fake) Followed() (follow.Policies, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.follow.policies, f.follow.asked
}

func (f *Fake) serveFollow(w http.ResponseWriter, r *http.Request) {
	var q follow.Request
	if json.NewDecoder(r.Body).Decode(&q) != nil || q.Verify(f.PublicKey()) != nil {
		http.Error(w, `{"error":"bad request"}`, 400)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	s := &f.follow
	if s.state == "" {
		http.NotFound(w, r)
		return
	}
	s.asked++
	if s.session == "" {
		s.session, s.seq = rand.Text(), map[string]int64{}
	}
	if q.Session != s.session || q.Seq <= s.seq[q.Device] {
		json.NewEncoder(w).Encode(follow.SayAgain(follow.Memory{Session: s.session, Seq: s.seq[q.Device]}, q, f.Key))
		return
	}
	s.seq[q.Device] = q.Seq
	if s.state != follow.OK {
		json.NewEncoder(w).Encode(follow.Say(s.state, q, f.Key))
		return
	}
	var a follow.Answer
	if q.Edit != "" {
		e, err := s.turn.Open(q, f.PublicKey())
		a.Problem = "somebody else changed the policy"
		if err != nil {
			a.Problem = err.Error()
		}
		for i, p := range s.policies.Policies {
			if err == nil && p.Same(e.Base) {
				e.New.Tunnels, e.New.Enabled, e.New.Offered = p.Tunnels, p.Enabled, p.Offered
				s.policies.Policies = append([]follow.Policy(nil), s.policies.Policies...)
				s.policies.Policies[i], a.Problem = e.New, ""
			}
		}
	}
	s.turn = follow.Turn{}
	if s.policies.MayEdit {
		s.turn, _ = follow.NewTurn()
	}
	a.Turn, a.Rev = s.turn.Public(), s.policies.Rev(f.Key)
	if a.Rev != q.Rev {
		p := s.policies
		a.Policies = &p
	}
	rep, err := a.Reply(q, f.Key)
	if err != nil {
		http.Error(w, `{"error":"cannot answer"}`, 500)
		return
	}
	json.NewEncoder(w).Encode(rep)
}
