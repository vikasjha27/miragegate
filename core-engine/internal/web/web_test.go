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
