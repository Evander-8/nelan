// Package resources embeds the files shared by MyGo packaging and the app.
package resources

import _ "embed"

//go:generate go run generate_icon.go

// IconPNG is the macOS Dock representation, with transparent margins.
//
//go:embed icon.png
var IconPNG []byte
