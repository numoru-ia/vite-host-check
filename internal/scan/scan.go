package scan

import (
	"bufio"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Version is a resolved vite or vite-plus version found in a lockfile or in node_modules.
type Version struct {
	Project string // directory of the project (where the lockfile or node_modules lives)
	File    string
	Package string
	Version string
}

// Exposure is a place that starts or configures the Vite dev server on a non-loopback address.
type Exposure struct {
	Project string // nearest directory with a package.json, or the scan root
	File    string
	Line    int
	Text    string
}

// Result is what Scan found under one root.
type Result struct {
	Versions  []Version
	Exposures []Exposure
}

var skipDirs = map[string]bool{".git": true, "node_modules": true, "dist": true, "build": true, "vendor": true, ".next": true, ".nuxt": true, ".output": true, "coverage": true}

// Files (besides package.json and vite.config.*) whose lines are checked for "vite ... --host".
var textFiles = regexp.MustCompile(`(?i)^(dockerfile.*|.*\.dockerfile|containerfile|(docker-)?compose.*\.ya?ml|devcontainer\.json|\.devcontainer\.json|agents\.md|claude\.md|gemini\.md|\.cursorrules|procfile|makefile|justfile|.*\.sh)$`)

var viteConfig = regexp.MustCompile(`^vite\.config\.(js|ts|mjs|mts|cjs|cts)$`)

// host: true | '0.0.0.0' | "::" in a vite config (server.host or preview.host).
var configHost = regexp.MustCompile(`\bhost\s*:\s*(true\b|['"\x60](0\.0\.0\.0|::)['"\x60])`)

var loopback = map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true, "[::1]": true}

// Scan walks root and collects versions and exposures. It never executes anything.
func Scan(root string) (Result, error) {
	var res Result
	projects := map[string]bool{}
	type pending struct {
		path string
		kind string
	}
	var files []pending
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entries are skipped, not fatal
		}
		name := d.Name()
		if d.IsDir() {
			if p != root && skipDirs[name] {
				return filepath.SkipDir
			}
			return nil
		}
		dir := filepath.Dir(p)
		switch {
		case name == "package.json":
			projects[dir] = true
			files = append(files, pending{p, "package.json"})
		case name == "package-lock.json", name == "npm-shrinkwrap.json":
			files = append(files, pending{p, "npm-lock"})
		case name == "pnpm-lock.yaml":
			files = append(files, pending{p, "pnpm-lock"})
		case name == "yarn.lock":
			files = append(files, pending{p, "yarn-lock"})
		case name == "bun.lock":
			files = append(files, pending{p, "bun-lock"})
		case viteConfig.MatchString(name):
			files = append(files, pending{p, "vite-config"})
		case textFiles.MatchString(name):
			files = append(files, pending{p, "text"})
		}
		return nil
	})
	if err != nil {
		return res, err
	}
	projectOf := func(p string) string {
		for d := filepath.Dir(p); ; d = filepath.Dir(d) {
			if projects[d] {
				return d
			}
			if d == root || d == filepath.Dir(d) {
				return root
			}
		}
	}
	for _, f := range files {
		b, err := os.ReadFile(f.path)
		if err != nil {
			continue
		}
		dir := filepath.Dir(f.path)
		switch f.kind {
		case "package.json":
			res.Exposures = append(res.Exposures, packageJSONExposures(b, f.path, dir)...)
			res.Versions = append(res.Versions, installed(dir)...)
		case "npm-lock":
			res.Versions = append(res.Versions, tag(npmLock(b), dir, f.path)...)
		case "pnpm-lock":
			res.Versions = append(res.Versions, tag(pnpmLock(b), dir, f.path)...)
		case "yarn-lock":
			res.Versions = append(res.Versions, tag(yarnLock(b), dir, f.path)...)
		case "bun-lock":
			res.Versions = append(res.Versions, tag(bunLock(b), dir, f.path)...)
		case "vite-config":
			res.Exposures = append(res.Exposures, lineExposures(b, f.path, projectOf(f.path), func(l string) bool {
				return configHost.MatchString(stripComment(l))
			})...)
		case "text":
			res.Exposures = append(res.Exposures, lineExposures(b, f.path, projectOf(f.path), func(l string) bool {
				return strings.Contains(strings.ToLower(l), "vite") && hostFlag(l)
			})...)
		}
	}
	res.Versions = dedupe(res.Versions)
	return res, nil
}

func stripComment(l string) string {
	if i := strings.Index(l, "//"); i >= 0 {
		return l[:i]
	}
	return l
}

// hostFlag reports whether a command line passes --host bound to something other than loopback:
// "--host", "--host 0.0.0.0", "--host=::". "--host localhost" and "--hostname" do not count.
func hostFlag(s string) bool {
	for i := 0; ; {
		j := strings.Index(s[i:], "--host")
		if j < 0 {
			return false
		}
		k := i + j + len("--host")
		i = k
		if k < len(s) && (isWord(s[k]) || s[k] == '-') {
			continue // --hostname, --host-x
		}
		val := ""
		if k < len(s) && (s[k] == '=' || s[k] == ' ') {
			rest := strings.TrimLeft(s[k+1:], " ")
			end := strings.IndexAny(rest, " \t'\"`;&|)")
			if end < 0 {
				end = len(rest)
			}
			val = rest[:end]
		}
		if val == "" || strings.HasPrefix(val, "-") || !loopback[val] {
			return true
		}
	}
}

func isWord(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func packageJSONExposures(b []byte, path, dir string) []Exposure {
	var pj struct {
		Scripts map[string]string `json:"scripts"`
	}
	if json.Unmarshal(b, &pj) != nil {
		return nil
	}
	names := make([]string, 0, len(pj.Scripts))
	for k := range pj.Scripts {
		names = append(names, k)
	}
	sort.Strings(names)
	var out []Exposure
	lines := strings.Split(string(b), "\n")
	for _, k := range names {
		cmd := pj.Scripts[k]
		if !strings.Contains(cmd, "vite") || !hostFlag(cmd) {
			continue
		}
		line := 0
		key := `"` + k + `"`
		for i, l := range lines {
			if strings.Contains(l, key) {
				line = i + 1
				break
			}
		}
		out = append(out, Exposure{Project: dir, File: path, Line: line, Text: "scripts." + k + ": " + cmd})
	}
	return out
}

func lineExposures(b []byte, path, project string, match func(string) bool) []Exposure {
	var out []Exposure
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	n := 0
	for sc.Scan() {
		n++
		l := sc.Text()
		if match(l) {
			out = append(out, Exposure{Project: project, File: path, Line: n, Text: strings.TrimSpace(l)})
		}
	}
	return out
}

func installed(dir string) []Version {
	var out []Version
	for pkg := range Affected {
		p := filepath.Join(dir, "node_modules", pkg, "package.json")
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var pj struct {
			Name, Version string
		}
		if json.Unmarshal(b, &pj) == nil && pj.Name == pkg && pj.Version != "" {
			out = append(out, Version{Project: dir, File: p, Package: pkg, Version: pj.Version})
		}
	}
	return out
}

type pv struct{ pkg, ver string }

func tag(found []pv, dir, file string) []Version {
	out := make([]Version, 0, len(found))
	for _, f := range found {
		out = append(out, Version{Project: dir, File: file, Package: f.pkg, Version: f.ver})
	}
	return out
}

// npmLock reads lockfile v2/v3 "packages" and v1 "dependencies" (recursively).
func npmLock(b []byte) []pv {
	var lock struct {
		Packages map[string]struct {
			Version string `json:"version"`
			Name    string `json:"name"`
		} `json:"packages"`
		Dependencies map[string]json.RawMessage `json:"dependencies"`
	}
	if json.Unmarshal(b, &lock) != nil {
		return nil
	}
	var out []pv
	for k, p := range lock.Packages {
		i := strings.LastIndex(k, "node_modules/")
		if i < 0 {
			continue
		}
		name := k[i+len("node_modules/"):]
		if p.Name != "" {
			name = p.Name // aliased install: "node_modules/x": {"name": "vite"}
		}
		if _, ok := Affected[name]; ok {
			out = append(out, pv{name, p.Version})
		}
	}
	var walk func(map[string]json.RawMessage)
	walk = func(deps map[string]json.RawMessage) {
		for name, raw := range deps {
			var d struct {
				Version      string                     `json:"version"`
				Dependencies map[string]json.RawMessage `json:"dependencies"`
			}
			if json.Unmarshal(raw, &d) != nil {
				continue
			}
			if _, ok := Affected[name]; ok {
				out = append(out, pv{name, d.Version})
			}
			walk(d.Dependencies)
		}
	}
	walk(lock.Dependencies)
	return out
}

// pnpm v6-v9 keys: "/vite@4.5.0:", "/vite/4.5.0:", "vite@8.3.6:", "vite@8.3.6(@types/node@22.0.0):".
var pnpmKey = regexp.MustCompile(`(?m)^\s+['"]?/?(vite|vite-plus)[@/](\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)(?:\(|['"]?:)`)

func pnpmLock(b []byte) []pv {
	var out []pv
	for _, m := range pnpmKey.FindAllStringSubmatch(string(b), -1) {
		out = append(out, pv{m[1], m[2]})
	}
	return out
}

// yarnLock reads classic and berry lockfiles: a header naming vite@<range>, then a version line.
func yarnLock(b []byte) []pv {
	var out []pv
	cur := ""
	for _, l := range strings.Split(string(b), "\n") {
		if l != "" && l[0] != ' ' && l[0] != '#' {
			cur = ""
			for _, entry := range strings.Split(strings.TrimSuffix(strings.TrimSpace(l), ":"), ",") {
				e := strings.Trim(strings.TrimSpace(entry), `"`)
				for pkg := range Affected {
					if strings.HasPrefix(e, pkg+"@") {
						cur = pkg
					}
				}
			}
			continue
		}
		if cur == "" {
			continue
		}
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "version ") || strings.HasPrefix(t, "version:") {
			v := strings.Trim(strings.TrimSpace(strings.TrimLeft(t[len("version"):], ": ")), `"`)
			out = append(out, pv{cur, v})
			cur = ""
		}
	}
	return out
}

var bunEntry = regexp.MustCompile(`"(vite|vite-plus)@(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)"`)

func bunLock(b []byte) []pv {
	var out []pv
	for _, m := range bunEntry.FindAllStringSubmatch(string(b), -1) {
		out = append(out, pv{m[1], m[2]})
	}
	return out
}

// dedupe keeps one entry per project, package and version, preferring the installed copy
// in node_modules (what actually runs) over the lockfile entry.
func dedupe(vs []Version) []Version {
	sort.SliceStable(vs, func(i, j int) bool {
		return strings.Contains(vs[i].File, "node_modules") && !strings.Contains(vs[j].File, "node_modules")
	})
	seen := map[string]bool{}
	var out []Version
	for _, v := range vs {
		k := v.Project + "\x00" + v.Package + "\x00" + v.Version
		if !seen[k] {
			seen[k] = true
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Version < out[j].Version
	})
	return out
}
