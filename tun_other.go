//go:build !darwin

package main

import (
	"nelan/internal/app"
	"nelan/internal/platform"
)

func runTUNHelper() bool                               { return false }
func systemTunStarter(*platform.Routes) app.TunStarter { return nil }
