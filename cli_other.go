//go:build !windows

package main

import "context"

func attachCLIConsole(context.CancelFunc) {}
