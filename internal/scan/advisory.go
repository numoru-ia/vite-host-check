// Package scan finds Vite versions affected by GHSA-p4f5-76q4-ffq7 (CVE-2026-140097) in lockfiles
// and installed packages, and the places where a project exposes the Vite dev server to the network.
package scan

import (
	"strconv"
	"strings"
)

// AdvisoryID is the GitHub advisory this tool checks for.
const AdvisoryID = "GHSA-p4f5-76q4-ffq7"

// CVE is the CVE alias of AdvisoryID.
const CVE = "CVE-2026-140097"

// Range is a half-open version interval [Min, Below). An empty Min means "any version below".
type Range struct {
	Min, Below string
}

// Affected lists the vulnerable ranges per package, as published in the advisory
// (GitHub Advisory Database, 2026-12-16).
var Affected = map[string][]Range{
	"vite": {
		{"4.0.0", "6.4.6"},
		{"7.0.0", "7.3.8"},
		{"8.0.0", "8.1.7"},
		{"8.2.0", "8.2.5"},
		{"8.3.0", "8.3.7"},
	},
	"vite-plus": {
		{"", "1.5.1"},
	},
}

// FixedFor returns the first patched version for the range that contains v, or "".
func FixedFor(pkg, v string) string {
	for _, r := range Affected[pkg] {
		if inRange(v, r) {
			return r.Below
		}
	}
	return ""
}

// IsAffected reports whether version v of pkg is in an affected range.
func IsAffected(pkg, v string) bool { return FixedFor(pkg, v) != "" }

func inRange(v string, r Range) bool {
	if _, ok := parse(v); !ok {
		return false
	}
	if r.Min != "" && compare(v, r.Min) < 0 {
		return false
	}
	return compare(v, r.Below) < 0
}

type semver struct {
	n   [3]int
	pre string
}

func parse(v string) (semver, bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	var s semver
	if i := strings.IndexByte(v, '-'); i >= 0 {
		s.pre = v[i+1:]
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return s, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return s, false
		}
		s.n[i] = n
	}
	return s, true
}

// compare orders versions; a prerelease sorts before its release. Invalid versions compare equal.
func compare(a, b string) int {
	x, ok1 := parse(a)
	y, ok2 := parse(b)
	if !ok1 || !ok2 {
		return 0
	}
	for i := 0; i < 3; i++ {
		if x.n[i] != y.n[i] {
			if x.n[i] < y.n[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case x.pre == y.pre:
		return 0
	case x.pre == "":
		return 1
	case y.pre == "":
		return -1
	case x.pre < y.pre:
		return -1
	default:
		return 1
	}
}
