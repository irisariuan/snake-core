package worker

// allowed: Windows has no right of its own for using the network, and a file
// that everyone may read is readable for everyone.
func allowed(what string) bool { return what == "connects" }
