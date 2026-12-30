package extension

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
)

// mirror is what stands for the Host in a process of its own.
type mirror struct {
	*Stores
	order sync.Mutex
	tell  func(id uint64, d deeds)
}

func (m *mirror) commit(id uint64, d deeds) {
	m.order.Lock()
	defer m.order.Unlock()
	m.apply(slices.DeleteFunc(slices.Clone(d.Writes), func(w Write) bool { return w.aside }))
	m.tell(id, d)
}

// In frames all texts stand one behind the other in the body, and the head
// has only how long each is: JSON could make six bytes of each.

type packedArea struct {
	Area string `json:"area"`
	Gen  uint64 `json:"gen"`
	Lens []int  `json:"lens"` // of a name, of its value, and so on
}

type packedDeeds struct {
	Writes []packedWrite `json:"writes,omitempty"`
	Sends  []packedSend  `json:"sends,omitempty"`
	Calls  []packedCall  `json:"calls,omitempty"`
}

type packedWrite struct {
	Area  string `json:"area"`
	Gen   uint64 `json:"gen"`
	Name  int    `json:"name"`
	Value int    `json:"value"` // -1: it is taken out
	Aside bool   `json:"aside,omitempty"`
}

type packedSend struct {
	To   string `json:"to"`
	Text int    `json:"text"`
}

type packedCall struct {
	call
	Text int `json:"text"` // the body; -1: none
}

func packArea(area string, all func(string) (map[string]string, uint64)) (*packedArea, *string) {
	values, gen := all(area)
	p := &packedArea{Area: area, Gen: gen, Lens: []int{}}
	var b strings.Builder
	for _, name := range slices.Sorted(maps.Keys(values)) {
		b.WriteString(name)
		b.WriteString(values[name])
		p.Lens = append(p.Lens, len(name), len(values[name]))
	}
	body := b.String()
	return p, &body
}

var errFrame = errors.New("extension: a frame is wrong")

// cutter takes texts from the front of a body.
type cutter struct {
	left string
	bad  bool
}

func newCutter(body *string) *cutter {
	if body == nil {
		return &cutter{}
	}
	return &cutter{left: *body}
}

func (c *cutter) take(n int) string {
	if n < 0 || n > len(c.left) {
		c.bad = true
		return ""
	}
	s := c.left[:n]
	c.left = c.left[n:]
	return s
}

func (p *packedArea) unpack(body *string) (map[string]string, error) {
	c := newCutter(body)
	out := map[string]string{}
	for i := 0; i+1 < len(p.Lens); i += 2 {
		name := c.take(p.Lens[i])
		out[name] = c.take(p.Lens[i+1])
	}
	if c.bad {
		return nil, errFrame
	}
	return out, nil
}

func packDeeds(d deeds) (*packedDeeds, *string) {
	p := &packedDeeds{}
	var b strings.Builder
	for _, w := range d.Writes {
		b.WriteString(w.Name)
		one := packedWrite{w.Area, w.gen, len(w.Name), -1, w.aside}
		if w.Value != nil {
			b.WriteString(*w.Value)
			one.Value = len(*w.Value)
		}
		p.Writes = append(p.Writes, one)
	}
	for _, s := range d.Sends {
		b.WriteString(s.Text)
		p.Sends = append(p.Sends, packedSend{s.To, len(s.Text)})
	}
	for _, c := range d.Calls {
		one := packedCall{c, -1}
		if c.Body != nil {
			b.WriteString(*c.Body)
			one.Text = len(*c.Body)
		}
		p.Calls = append(p.Calls, one)
	}
	body := b.String()
	return p, &body
}

// unpack reads what a process says. Whether the extension may do that is
// looked at by the Host.
func (p *packedDeeds) unpack(body *string) (d deeds, err error) {
	if len(p.Writes) > writesMost || len(p.Sends) > sendsMost || len(p.Calls) > callsMost {
		return d, errFrame
	}
	c := newCutter(body)
	for _, w := range p.Writes {
		one := Write{Area: w.Area, Name: c.take(w.Name), gen: w.Gen, aside: w.Aside}
		if w.Value != -1 {
			v := c.take(w.Value)
			one.Value = &v
		}
		d.Writes = append(d.Writes, one)
	}
	for _, s := range p.Sends {
		d.Sends = append(d.Sends, send{s.To, c.take(s.Text)})
	}
	for _, one := range p.Calls {
		if one.Text != -1 {
			b := c.take(one.Text)
			one.call.Body = &b
		}
		d.Calls = append(d.Calls, one.call)
	}
	if c.bad {
		return deeds{}, errFrame
	}
	return d, nil
}
