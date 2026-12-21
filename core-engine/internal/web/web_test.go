package web

import (
	"io/fs"
	"strings"
	"testing"
)

func TestEmbeddedAssetsContainDashboard(t *testing.T) {
	fsys := FS()
	data, err := fs.ReadFile(fsys, "index.html")
	if err != nil {
		t.Fatalf("index.html not embedded: %v", err)
	}
	body := string(data)
	// AGENTS.md §2: HTMX + Tailwind, no build step.
	for _, marker := range []string{"htmx.org", "tailwindcss", "MirageGate"} {
		if !strings.Contains(body, marker) {
			t.Errorf("dashboard missing %q", marker)
		}
	}
	if strings.Contains(body, "package.json") || strings.Contains(body, "npm ") {
		t.Error("dashboard references a Node.js toolchain (forbidden by AGENTS.md)")
	}
}

// TestNavbarIsSharedPartial verifies the top navigation exists exactly once
// (navbar.html) and every page includes it via the template action instead of
// duplicating the markup.
func TestNavbarIsSharedPartial(t *testing.T) {
	fsys := FS()

	nav, err := fs.ReadFile(fsys, "navbar.html")
	if err != nil {
		t.Fatalf("navbar.html not embedded: %v", err)
	}
	navBody := string(nav)
	if !strings.Contains(navBody, `{{define "navbar"}}`) {
		t.Error("navbar.html must define the shared navbar template")
	}
	for _, marker := range []string{
		`href="/"`, `href="/settings"`, `href="/exports/miragegate_actors.map"`,
		"live ingestion", "MirageGate",
	} {
		if !strings.Contains(navBody, marker) {
			t.Errorf("navbar missing %q", marker)
		}
	}

	for _, page := range []string{"index.html", "settings.html"} {
		data, err := fs.ReadFile(fsys, page)
		if err != nil {
			t.Fatalf("%s not embedded: %v", page, err)
		}
		body := string(data)
		if !strings.Contains(body, `{{template "navbar" .}}`) {
			t.Errorf("%s must include the shared navbar partial", page)
		}
		if strings.Contains(body, "<header") {
			t.Errorf("%s duplicates the navbar markup — include the partial instead", page)
		}
	}
}
