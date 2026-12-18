package scan

import (
	"path/filepath"
	"sort"
	"strings"
)

// Status of a finding, from most to least severe.
const (
	ExposedVulnerable = "exposed-vulnerable" // affected version + the project exposes the dev server
	Vulnerable        = "vulnerable"         // affected version, no exposure found in the project
	ExposedPatched    = "exposed"            // exposure, but every version found is patched (or none found)
)

// Finding is one line of the report.
type Finding struct {
	Status  string
	Project string
	Package string
	Version string
	Fixed   string
	File    string
	Line    int
	Detail  string
}

// related reports whether a and b are the same directory or one contains the other
// (a Dockerfile at a monorepo root exposes the dev server of a package below it).
func related(a, b string) bool {
	if a == b {
		return true
	}
	return within(a, b) || within(b, a)
}

func within(child, parent string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && rel != "." && !strings.HasPrefix(rel, "..")
}

// Classify turns raw results into findings.
func Classify(r Result) []Finding {
	var out []Finding
	usedExposure := make([]bool, len(r.Exposures))
	for _, v := range r.Versions {
		fixed := FixedFor(v.Package, v.Version)
		if fixed == "" {
			continue
		}
		f := Finding{Status: Vulnerable, Project: v.Project, Package: v.Package, Version: v.Version, Fixed: fixed, File: v.File}
		more := 0
		for i, e := range r.Exposures {
			if !related(e.Project, v.Project) {
				continue
			}
			usedExposure[i] = true
			if f.Status == Vulnerable {
				f.Status = ExposedVulnerable
				f.Detail = e.File + lineSuffix(e.Line) + ": " + e.Text
			} else {
				more++
			}
		}
		if more > 0 {
			f.Detail += " (+" + itoa(more) + " more)"
		}
		out = append(out, f)
	}
	for i, e := range r.Exposures {
		if usedExposure[i] {
			continue
		}
		out = append(out, Finding{Status: ExposedPatched, Project: e.Project, File: e.File, Line: e.Line, Detail: e.Text})
	}
	rank := map[string]int{ExposedVulnerable: 0, Vulnerable: 1, ExposedPatched: 2}
	sort.SliceStable(out, func(i, j int) bool {
		if rank[out[i].Status] != rank[out[j].Status] {
			return rank[out[i].Status] < rank[out[j].Status]
		}
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Line < out[j].Line
	})
	return out
}

func lineSuffix(n int) string {
	if n <= 0 {
		return ""
	}
	return ":" + itoa(n)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
