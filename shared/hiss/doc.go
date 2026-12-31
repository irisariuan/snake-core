// Package hiss reads Hiss, version 2 of the rule language: one grammar for every
// place that has rules (a policy's connections, HTTPS interception, lists).
//
//	TARGET                    the place's own action: route, or inspect
//	on TRIGGER(TARGET) -> ACTION(...)   the same, started by something else
//	!TARGET                   leave it out, whatever else says
//	TARGET -> ACTION(...)     do this with it
//	if CONDITION { ... } else { ... }
//	const, var, fn            names for what is used more than once
//
// A target and a condition are the same thing, an expression over facts. A
// site is the fact written most often, so it stands there as it is.
//
// This package only reads and decides. What the facts are, and what an action
// does, is for the place (Place) to say: it lists them, and an editor's
// suggestions, the checks and the documentation all come from that list.
package hiss
