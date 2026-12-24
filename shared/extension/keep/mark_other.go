//go:build !unix

package keep

import "os"

func number(os.FileInfo) uint64 { return 0 }
