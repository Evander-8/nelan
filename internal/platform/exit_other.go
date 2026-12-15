//go:build !windows

package platform

import "os"

// ExitClean exits with code on non-zero status; code 0 returns normally from main.
func ExitClean(code int) {
	if code != 0 {
		os.Exit(code)
	}
}
