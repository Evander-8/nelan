//go:build !windows

package tun

import "context"

func clearInterfaceDNS(context.Context, string) error { return nil }
