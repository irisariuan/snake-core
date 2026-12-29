package policysync

import (
	"cmp"
	"errors"
	"slices"
	"strconv"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/match"
)

// What the person says of single things of the settings: only on this device, or
// on all devices again (OnlyHere in package config). here.go does it.

// Ref is something of this device's settings that can be kept here, named as
// they name it: the id of a policy, profile or exit, else the name.
type Ref struct {
	Kind string `json:"kind"` // as in Item
	ID   string `json:"id"`
}

// Choices are what the person chose since the last round (Round.Removing and
// Round.Taking; Staying goes in State.Here).
type Choices struct {
	Removing []Item `json:"removing,omitempty"`
	Taking   []Item `json:"taking,omitempty"`
	Staying  []Item `json:"staying,omitempty"`
}

// without are the choices but for what is said anew of these.
func (c Choices) without(all []Item) Choices {
	less := func(was []Item) []Item {
		return slices.DeleteFunc(slices.Clone(was), func(i Item) bool { return slices.Contains(all, i) })
	}
	return Choices{less(c.Removing), less(c.Taking), less(c.Staying)}
}

// The answers to an Ask, and what it asks.
const (
	// AskKeep: it is to be only here, and the other devices have it. They
	// KeepThere their version, or it goes from them (RemoveThere), unless
	// something of theirs uses it (Ask.UsedBy).
	AskKeep     = "keep"
	KeepThere   = "keep"
	RemoveThere = "remove"
	// AskWhich: it is to be on all devices again, and is not the same there.
	// All get this device's (ShareIt; what only it has in a folder stays here),
	// or this device TakeTheirs, or, if Ask.Both, both stay (ShareBoth).
	AskWhich   = "which"
	ShareIt    = "share"
	TakeTheirs = "take"
	ShareBoth  = "both"
	// AskInside: so is this folder, with things that the others never had: all
	// of it (ShareIt), or without those (ShareRest).
	AskInside = "inside"
	ShareRest = "share_rest"
)

// Ask is what the person has to say first.
type Ask struct {
	Asks string `json:"asks"`
	// UsedBy are the other devices' policies that use it.
	UsedBy []string `json:"used_by,omitempty"`
	// Alone is what only this device has in the folder.
	Alone []string `json:"alone,omitempty"`
	Both  bool     `json:"both,omitempty"`
}

var (
	errNotThere  = errors.New("this is not in the settings of this device any more")
	errOfRouter  = errors.New("this comes from a router: it is not synced")
	errInFolder  = errors.New("its folder is only on this device, with all in it")
	errTheirs    = errors.New("the other devices do not have it any more")
	errNoAnswer  = errors.New("this answer does not fit here")
	errOnlyTwins = errors.New("only a policy or a profile can be there twice")
)

// keeper knows what is where.
type keeper struct {
	c           *config.Config
	s           State
	said        Choices
	ownSwitches bool
}

// isThere: the other devices have a version of it.
func (k keeper) isThere(i Item) bool {
	return k.s.Local.at(i) != nil && !slices.Contains(k.said.Removing, i)
}

func (k keeper) isTaking(i Item) bool { return slices.Contains(k.said.Taking, i) }

// thing is one of the settings that can be kept here.
type thing struct {
	ref    Ref
	item   Item // without a name, it was in no round yet
	name   string
	mark   *bool
	folder string // that it is in
	router bool
}

// all are the things of the settings that can be kept here.
func (k keeper) all(yield func(thing) bool) {
	c := k.c
	see := func(kd kind, id, uid, name string, mark *bool, folder string, router bool) bool {
		return yield(thing{Ref{kindNames[kd], id}, item(kd, uid), name, mark, folder, router})
	}
	for i := range c.Folders {
		if f := &c.Folders[i]; !see(folders, f.Name, f.Name, f.Name, &f.OnlyHere, f.Parent, f.From != nil) {
			return
		}
	}
	for i := range c.Policies {
		if p := &c.Policies[i]; !see(policies, strconv.Itoa(p.ID), p.UID, p.Name, &p.OnlyHere, p.Folder, p.From != nil) {
			return
		}
	}
	for i := range c.Profiles {
		if p := &c.Profiles[i]; !see(profiles, strconv.Itoa(p.ID), p.UID, p.Name, &p.OnlyHere, "", p.From != nil) {
			return
		}
	}
	for i := range c.Exits {
		if e := &c.Exits[i]; !see(exits, e.ID, e.UID, e.Name, &e.OnlyHere, "", false) {
			return
		}
	}
	for i := range c.RuleLists {
		if l := &c.RuleLists[i]; !see(lists, l.Name, l.Name, l.Name, &l.OnlyHere, "", l.From != nil) {
			return
		}
	}
	for i := range c.MITMLists {
		if l := &c.MITMLists[i]; !see(mitmLists, l.Name, l.Name, l.Name, &l.OnlyHere, "", false) {
			return
		}
	}
	for i := range c.Extensions {
		if x := &c.Extensions[i]; !see(extensions, x.Name, match.ExtensionKey(x.Name), x.Name, &x.OnlyHere, "", x.From != nil) {
			return
		}
	}
}

// keptIn is the folder that keeps what is in this one here, "" if none does.
func (k keeper) keptIn(folder string) string {
	for _, f := range chain(k.c, folder) {
		if f.OnlyHere && f.From == nil {
			return f.Name
		}
	}
	return ""
}

// within is f, with all that is in it if it is a folder.
func (k keeper) within(f thing) []thing {
	out := []thing{f}
	if f.item.kind() == folders {
		for x := range k.all {
			if !x.router && x.folder != "" && x.ref != f.ref && isIn(k.c, x.folder, f.name) {
				out = append(out, x)
			}
		}
	}
	return out
}

func itemsIn(all []thing) (out []Item) {
	for _, f := range all {
		out = append(out, f.item)
	}
	return out
}

// differs: the others' version is not as the one here would be there.
func (k keeper) differs(all []thing) bool {
	c := clone(k.c)
	for i := range c.Policies {
		c.Policies[i] = withoutHere(c.Policies[i])
	}
	for i := range c.MITMLists { // one kept here is left out
		c.MITMLists[i].OnlyHere = false
	}
	here := localOf(c, routersOf(c))
	less := []string{"only_here", "at"} // a place in the list is no version
	if k.ownSwitches {
		less = append(less, "enabled", "off", "policies")
	}
	return slices.ContainsFunc(all, func(f thing) bool {
		if !k.isThere(f.item) {
			return false
		}
		mine := here.at(f.item)
		return mine != nil && !mine.without(less...).same(k.s.Local.at(f.item).without(less...))
	})
}

// usedThere are the other devices' policies that use it.
func (k keeper) usedThere(f thing) (out []string) {
	if k.s.Local == nil {
		return nil
	}
	n, script := f.item.Name, asksFor{}
	if f.item.kind() == extensions {
		script = asks(f.name)
	}
	for _, p := range k.s.Local.Policies {
		uses := false
		switch f.item.kind() {
		case exits:
			uses = slices.Contains(p.exitsNamed(), n)
		case lists:
			uses = slices.Contains(p.texts("lists"), n)
		case mitmLists:
			uses = slices.Contains(p.texts("mitm_lists"), n)
		case extensions:
			uses = script.any(p.texts("domains"), p.texts("mitm"))
		}
		if uses && k.isThere(item(policies, p.text("uid"))) {
			out = append(out, p.text("name"))
		}
	}
	return out
}

// Keep has something be only on this device (here), or on all devices again.
// answer is what the person said to the Ask, "" at first. It returns the
// settings to have (nil: as they are), and what to do with the Choices as they
// are by then; or what to ask the person, and then nothing else. s is what the
// last round kept.
func Keep(c *config.Config, s State, said Choices, ownSwitches bool, what Ref, here bool, answer string, newID func() string) (*config.Config, func(Choices) Choices, *Ask, error) {
	k := keeper{c: clone(c), s: s, said: said, ownSwitches: ownSwitches}
	fillUIDs(k.c, newID)
	var f thing
	for x := range k.all {
		if x.ref == what {
			f = x
			break
		}
	}
	switch {
	case f.mark == nil:
		return nil, nil, nil, errNotThere
	case f.router:
		return nil, nil, nil, errOfRouter
	}
	outer, all := k.keptIn(f.folder), k.within(f)
	kept := *f.mark || outer != ""
	if here {
		return k.keepHere(f, all, kept, answer)
	}
	if outer != "" {
		return nil, nil, nil, errInFolder
	}
	if !kept {
		return nil, nil, nil, nil
	}
	return k.share(f, all, answer, newID)
}

func (k keeper) keepHere(f thing, all []thing, kept bool, answer string) (*config.Config, func(Choices) Choices, *Ask, error) {
	names := itemsIn(all)
	var there []Item
	for _, i := range names {
		if k.isThere(i) {
			there = append(there, i)
		}
	}
	switch answer {
	case "":
		if kept && !k.isTaking(f.item) {
			return nil, nil, nil, nil
		}
		if len(there) > 0 && !kept {
			return nil, nil, &Ask{Asks: AskKeep, UsedBy: k.usedThere(f)}, nil
		}
	case KeepThere:
	case RemoveThere:
		if used := k.usedThere(f); len(used) > 0 {
			return nil, nil, &Ask{Asks: AskKeep, UsedBy: used}, nil
		}
	default:
		return nil, nil, nil, errNoAnswer
	}
	for _, x := range all {
		*x.mark = true
	}
	return k.c, func(c Choices) Choices {
		if c = c.without(names); answer == RemoveThere {
			c.Removing = append(c.Removing, there...)
		} else {
			// Also when it is deleted or gets another name before the next round.
			c.Staying = append(c.Staying, there...)
		}
		return c
	}, nil, nil
}

func (k keeper) share(f thing, all []thing, answer string, newID func() string) (*config.Config, func(Choices) Choices, *Ask, error) {
	names, two := itemsIn(all), f.item.kind() == policies || f.item.kind() == profiles
	var there []Item
	var alone []string
	for _, x := range all {
		if k.isThere(x.item) {
			there = append(there, x.item)
		} else if x.ref != f.ref {
			alone = append(alone, x.name)
		}
	}
	differs := k.differs(all)
	if answer == "" {
		switch {
		case k.isTaking(f.item):
			return nil, nil, nil, nil // it is on its way
		case differs:
			return nil, nil, &Ask{Asks: AskWhich, Alone: alone, Both: two}, nil
		case len(alone) > 0:
			return nil, nil, &Ask{Asks: AskInside, Alone: alone}, nil
		}
		answer = ShareIt
	}
	switch answer {
	case ShareIt, ShareRest:
		rest := answer == ShareRest || differs
		for _, x := range all {
			if !rest || x.ref == f.ref || k.isThere(x.item) {
				*x.mark = false
			}
		}
	case TakeTheirs:
		if len(there) == 0 {
			return nil, nil, nil, errTheirs
		}
		// The next round takes the mark away.
		return nil, func(c Choices) Choices {
			c = c.without(names)
			c.Taking = append(c.Taking, there...)
			return c
		}, nil, nil
	case ShareBoth:
		if !two {
			return nil, nil, nil, errOnlyTwins
		}
		// This one becomes a thing of its own; the others' comes by itself.
		*f.mark = false
		for i := range k.c.Policies {
			if p := &k.c.Policies[i]; f.mark == &p.OnlyHere {
				p.UID, p.Name = newID(), other(p.Name)
			}
		}
		for i := range k.c.Profiles {
			if p := &k.c.Profiles[i]; f.mark == &p.OnlyHere {
				p.UID, p.Name = newID(), other(p.Name)
			}
		}
		return k.c, func(c Choices) Choices {
			c = c.without(names)
			c.Staying = append(c.Staying, there...)
			return c
		}, nil, nil
	default:
		return nil, nil, nil, errNoAnswer
	}
	return k.c, func(c Choices) Choices { return c.without(names) }, nil, nil
}

// KeptHere is what an app shows of all this.
type KeptHere struct {
	Items []KeptItem `json:"items"`
	Waits []Waiting  `json:"waits"`
}

// KeptItem is something that is only on this device.
type KeptItem struct {
	Ref
	Name string `json:"name"`
	// Folder is the one that keeps it here, "" if it is kept by itself.
	Folder string `json:"folder,omitempty"`
	// There: the other devices have a version of their own.
	There bool `json:"there,omitempty"`
	// Taking: theirs comes with the next round, and it is on all devices again.
	Taking bool `json:"taking,omitempty"`
}

// Waiting is a policy on all devices whose changes here do not go to the
// others: they keep the version that they have.
type Waiting struct {
	Ref
	Name string `json:"name"`
	Why  []Why  `json:"why"`
}

// Why a policy waits.
type Why struct {
	Kind string `json:"kind"`
	// Item is what it uses, and Name that of it, or the tag.
	Item *Ref   `json:"item,omitempty"`
	Name string `json:"name,omitempty"`
}

const (
	// WhyUses: it uses something that is only here.
	WhyUses = "uses"
	// Without its rules that are only here it would take every site of its
	// apps, count for every app, or have MITM rules for what no policy takes.
	WhyAllSites = "all_sites"
	WhyAllApps  = "all_apps"
	WhyMITM     = "mitm"
	// WhyTag: a rule names an app by a tag, and that app is only here.
	WhyTag = "tag"
)

// WhatIsHere lists it. c and s are not changed.
func WhatIsHere(c *config.Config, s State, said Choices) KeptHere {
	k := keeper{c: clone(c), s: s, said: said}
	out := KeptHere{Items: []KeptItem{}, Waits: []Waiting{}}
	for f := range k.all {
		if f.router {
			continue
		}
		if outer := k.keptIn(f.folder); *f.mark || outer != "" {
			out.Items = append(out.Items, KeptItem{Ref: f.ref, Name: f.name, Folder: outer, There: k.isThere(f.item), Taking: k.isTaking(f.item)})
		}
	}
	h := &here{whole: k.c}
	for _, p := range c.Policies {
		if p.From != nil {
			continue
		}
		if why := h.problems(p, k.isThere); len(why) > 0 {
			out.Waits = append(out.Waits, Waiting{Ref: Ref{kindNames[policies], strconv.Itoa(p.ID)}, Name: cmp.Or(p.Name, strconv.Itoa(p.ID)), Why: why})
		}
	}
	return out
}
