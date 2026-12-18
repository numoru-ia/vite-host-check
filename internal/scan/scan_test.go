package scan

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsAffected(t *testing.T) {
	cases := map[string]bool{
		"3.2.11": false, "4.0.0": true, "5.4.10": true, "6.4.5": true, "6.4.6": false,
		"7.0.0": true, "7.3.7": true, "7.3.8": false, "8.0.3": true, "8.1.6": true, "8.1.7": false,
		"8.2.0": true, "8.2.4": true, "8.2.5": false, "8.3.0": true, "8.3.6": true, "8.3.7": false,
		"8.3.7-beta.1": true, "8.4.4": false, "garbage": false,
	}
	for v, want := range cases {
		if got := IsAffected("vite", v); got != want {
			t.Errorf("vite %s: got %v want %v", v, got, want)
		}
	}
	if !IsAffected("vite-plus", "1.5.0") || IsAffected("vite-plus", "1.5.1") {
		t.Error("vite-plus range")
	}
	if FixedFor("vite", "7.1.0") != "7.3.8" {
		t.Error("fixed version for 7.x")
	}
}

func TestHostFlag(t *testing.T) {
	cases := map[string]bool{
		"vite --host":                  true,
		"vite --host 0.0.0.0":          true,
		"vite --host=0.0.0.0 --port 3": true,
		"vite --host --port 8080":      true,
		"vite --host localhost":        false,
		"vite --host=127.0.0.1":        false,
		"vite --hostname x":            false,
		"vite":                         false,
		"run `vite --host` for phones": true,
	}
	for s, want := range cases {
		if got := hostFlag(s); got != want {
			t.Errorf("%q: got %v want %v", s, got, want)
		}
	}
}

func TestLockParsers(t *testing.T) {
	npm := `{"lockfileVersion":3,"packages":{"":{},"node_modules/vite":{"version":"8.3.6"},"node_modules/a/node_modules/vite":{"version":"5.4.10"},"node_modules/vitest":{"version":"3.0.0"},"node_modules/v":{"name":"vite","version":"7.3.7"}}}`
	got := npmLock([]byte(npm))
	if len(got) != 3 {
		t.Fatalf("npm v3: %v", got)
	}
	v1 := `{"lockfileVersion":1,"dependencies":{"x":{"version":"1.0.0","dependencies":{"vite":{"version":"4.5.0"}}}}}`
	if got := npmLock([]byte(v1)); len(got) != 1 || got[0].ver != "4.5.0" {
		t.Fatalf("npm v1: %v", got)
	}
	pnpm := "packages:\n\n  vite@8.3.6(@types/node@22.0.0):\n    resolution: {}\n  /vite@4.5.0:\n    resolution: {}\n  vitest@3.0.0:\n    x: y\n  'vite-plus@1.4.0':\n    z: 1\n"
	if got := pnpmLock([]byte(pnpm)); len(got) != 3 {
		t.Fatalf("pnpm: %v", got)
	}
	yarn := "# yarn lockfile v1\n\n\"vite@^5.0.0\", vite@^5.4.0:\n  version \"5.4.10\"\n  resolved \"x\"\n\nvitest@^3:\n  version \"3.0.0\"\n\n\"vite@npm:^8.3.0\":\n  version: 8.3.6\n"
	if got := yarnLock([]byte(yarn)); len(got) != 2 || got[0].ver != "5.4.10" || got[1].ver != "8.3.6" {
		t.Fatalf("yarn: %v", got)
	}
	bun := `{"packages":{"vite":["vite@8.2.4","",{}],"vitest":["vitest@3.0.0"]}}`
	if got := bunLock([]byte(bun)); len(got) != 1 || got[0].ver != "8.2.4" {
		t.Fatalf("bun: %v", got)
	}
}

func write(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestScanClassify(t *testing.T) {
	root := t.TempDir()
	// exposed + vulnerable, exposure via a Dockerfile at the root (monorepo)
	write(t, root, "Dockerfile", "CMD [\"npx\", \"vite\", \"--host\", \"0.0.0.0\"]\n")
	write(t, root, "package.json", `{"private":true}`)
	write(t, root, "apps/web/package.json", `{"scripts":{"dev":"vite"}}`)
	write(t, root, "apps/web/package-lock.json", `{"packages":{"node_modules/vite":{"version":"7.3.7"}}}`)
	// separate project: vulnerable, not exposed
	other := t.TempDir()
	write(t, other, "package.json", `{"scripts":{"dev":"vite --host localhost"}}`)
	write(t, other, "pnpm-lock.yaml", "packages:\n  vite@8.3.6:\n    resolution: {}\n")
	write(t, other, "node_modules/vite/package.json", `{"name":"vite","version":"8.3.6"}`)
	// patched but exposed via config and AGENTS.md; node_modules ignored for exposure
	third := t.TempDir()
	write(t, third, "package.json", `{"scripts":{"dev":"vite"}}`)
	write(t, third, "package-lock.json", `{"packages":{"node_modules/vite":{"version":"8.4.4"}}}`)
	write(t, third, "vite.config.ts", "export default {\n  server: { host: true }, // LAN\n  // preview: { host: '0.0.0.0' }\n}\n")
	write(t, third, "AGENTS.md", "Start the preview with `npm exec vite --host`.\n")
	write(t, third, "node_modules/x/Dockerfile", "vite --host\n")

	r1, _ := Scan(root)
	f1 := Classify(r1)
	if len(f1) != 1 || f1[0].Status != ExposedVulnerable || f1[0].Version != "7.3.7" || f1[0].Fixed != "7.3.8" {
		t.Fatalf("root: %+v", f1)
	}
	r2, _ := Scan(other)
	f2 := Classify(r2)
	if len(f2) != 1 || f2[0].Status != Vulnerable || f2[0].Version != "8.3.6" {
		t.Fatalf("other: %+v", f2)
	}
	r3, _ := Scan(third)
	f3 := Classify(r3)
	if len(f3) != 2 {
		t.Fatalf("third: %+v", f3)
	}
	for _, f := range f3 {
		if f.Status != ExposedPatched {
			t.Fatalf("third status: %+v", f)
		}
	}
}
