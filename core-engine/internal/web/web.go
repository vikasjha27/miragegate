// Package web embeds the MirageGate dashboard assets. Per AGENTS.md the
// frontend is HTMX + Tailwind with no Node.js build step; the binary stays
// fully self-contained via //go:embed.
package web

import (
	"embed"
	"io/fs"
)

//go:embed assets
var assets embed.FS

// FS returns the embedded asset filesystem rooted at the assets directory.
func FS() fs.FS {
	sub, err := fs.Sub(assets, "assets")
	if err != nil {
		panic(err) // embed path is a compile-time constant; unreachable
	}
	return sub
}
