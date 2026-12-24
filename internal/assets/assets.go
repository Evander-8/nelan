// Package assets embeds nelan's brand logos and icon PNGs.
package assets

import _ "embed"

//go:generate go run generate_icon.go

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

// TrayTemplatePNG is the monochrome macOS and Windows tray mask rendered at 2x.
//
//go:embed tray_template_36.png
var TrayTemplatePNG []byte

// AppIconPNG is the same icon as the largest macOS bundle representation.
//
//go:embed icon.png
var AppIconPNG []byte
