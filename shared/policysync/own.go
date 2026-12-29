package policysync

// An exit can use tunnels that are not saved for all devices. Those stay on
// their device: the document says only which devices have such a tunnel
// there, so that a device without one blocks the traffic and does not send
// it another way.
const (
	ownTunnels = "own_tunnels"
	// apart says of an exit which tunnels it shares (Share): true: none, so
	// the document names none; false: all; not there: the saved ones.
	apart = "tunnels_apart"
	// someone stands for a device that is not known.
	someone = "?"
)

// Share says which tunnels of an exit the person's devices share.
type Share string

const (
	// ShareSaved: those that are saved for all devices. A device's others stay
	// unnamed.
	ShareSaved Share = "saved"
	// ShareNone: each device chooses for itself.
	ShareNone Share = "own"
	// ShareAll: the whole list, by name also what is not saved for all.
	ShareAll Share = "all"
)

func (f Fields) share() Share {
	switch f[apart] {
	case true:
		return ShareNone
	case false:
		return ShareAll
	}
	return ShareSaved
}

// sharesMore: the choice went to this from old, and the list of the device
// where that was made became everyone's.
func (f Fields) sharesMore(old Fields) bool {
	return f.share() != old.share() && (f.share() == ShareAll || old.share() == ShareNone)
}
