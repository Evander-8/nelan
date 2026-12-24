//go:build ignore

// Package the full-bleed Windows artwork at macOS icon sizes. Run with
// go generate ./resources after replacing internal/assets/logo_hd.png.
package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/png"
	"log"
	"os"

	"golang.org/x/image/draw"
)

func main() {
	src, err := os.ReadFile("../internal/assets/logo_hd.png")
	check(err)
	icon, err := png.Decode(bytes.NewReader(src))
	check(err)
	if icon.Bounds().Size() != image.Pt(1024, 1024) {
		log.Fatal("logo_hd.png must be 1024 × 1024")
	}
	// Use MyGo's PNG-backed ICNS representations, including Retina sizes.
	var bundle bytes.Buffer
	bundle.WriteString("icns")
	bundle.Write(make([]byte, 4))
	for _, entry := range []struct {
		id   string
		size int
	}{
		{"ic11", 32}, {"ic12", 64}, {"ic07", 128}, {"ic13", 256},
		{"ic08", 256}, {"ic14", 512}, {"ic09", 512}, {"ic10", 1024},
	} {
		size := entry.size
		canvas := image.NewNRGBA(image.Rect(0, 0, size, size))
		// An 824 pt face on a 1024 pt canvas keeps the Dock and Finder
		// aligned. Round margins symmetrically at smaller sizes.
		inset := (size*100 + 512) / 1024
		draw.CatmullRom.Scale(canvas, canvas.Bounds().Inset(inset), icon, icon.Bounds(), draw.Src, nil)
		var data bytes.Buffer
		check(png.Encode(&data, canvas))
		bundle.WriteString(entry.id)
		check(binary.Write(&bundle, binary.BigEndian, uint32(8+data.Len())))
		bundle.Write(data.Bytes())
		if size == 1024 {
			check(os.WriteFile("icon.png", data.Bytes(), 0644))
		}
	}
	binary.BigEndian.PutUint32(bundle.Bytes()[4:8], uint32(bundle.Len()))
	check(os.WriteFile("../internal/assets/nelan.icns", bundle.Bytes(), 0644))
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
