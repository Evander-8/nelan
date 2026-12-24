// Package assets embeds nelan's brand logos and icon PNGs.
package assets

import (
	_ "embed"

	"nelan/resources"
)

// LogoPNG is the 128x128 RGBA PNG icon for crisp HiDPI UI surfaces.
//
//go:embed logo_128.png
var LogoPNG []byte

// WordmarkSVG is the monochrome currentColor nelan wordmark in SVG format.
//
//go:embed wordmark.svg
var WordmarkSVG string

// WordmarkZhSVG is the monochrome currentColor bespoke Chinese wordmark ("匿连") in SVG format.
//
//go:embed wordmark_zh.svg
var WordmarkZhSVG string

// WindowIconPNG is the 64x64 RGBA PNG used for desktop window icons.
//
//go:embed icon_64.png
var WindowIconPNG []byte

// TrayIconPNG is the 32x32 RGBA PNG used for system tray icons.
//
//go:embed tray_32.png
var TrayIconPNG []byte

// TrayTemplatePNG is a black, transparent 18pt @2x mask for the macOS menu bar.
// Artwork from RipperTs/nelan, commit 2d9b704 (AGPL-3.0).
//
//go:embed tray_template_36.png
var TrayTemplatePNG []byte

// AppIconPNG is the same icon as the largest macOS bundle representation.
var AppIconPNG = resources.IconPNG
