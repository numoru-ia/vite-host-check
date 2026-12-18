// Command vite-host-check looks for Vite versions affected by GHSA-p4f5-76q4-ffq7
// (CVE-2026-140097, remote code execution in a network-exposed dev server) and for the
// places where a project exposes the dev server with --host or server.host. Offline.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/numoru-ia/vite-host-check/internal/scan"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("vite-host-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ci := fs.Bool("ci", false, "exit 2 if an affected version is found")
	md := fs.Bool("md", false, "print a Markdown table")
	ranges := fs.Bool("ranges", false, "print the affected ranges and exit")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: vite-host-check [-ci] [-md] [-ranges] [dir ...]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if *ranges {
		fmt.Fprintf(stdout, "%s (%s)\n", scan.AdvisoryID, scan.CVE)
		for _, pkg := range []string{"vite", "vite-plus"} {
			for _, r := range scan.Affected[pkg] {
				min := r.Min
				if min == "" {
					min = "0"
				}
				fmt.Fprintf(stdout, "%s >= %s, < %s  -> %s\n", pkg, min, r.Below, r.Below)
			}
		}
		return 0
	}
	roots := fs.Args()
	if len(roots) == 0 {
		roots = []string{"."}
	}
	var all []scan.Finding
	for _, root := range roots {
		st, err := os.Stat(root)
		if err != nil || !st.IsDir() {
			fmt.Fprintf(stderr, "vite-host-check: %s is not a directory\n", root)
			return 1
		}
		res, err := scan.Scan(root)
		if err != nil {
			fmt.Fprintf(stderr, "vite-host-check: %v\n", err)
			return 1
		}
		all = append(all, scan.Classify(res)...)
	}
	affected := 0
	for _, f := range all {
		if f.Status != scan.ExposedPatched {
			affected++
		}
	}
	if *md {
		fmt.Fprintln(stdout, "| Status | Package | Version | Fixed in | File | Detail |")
		fmt.Fprintln(stdout, "|---|---|---|---|---|---|")
	}
	for _, f := range all {
		file := f.File
		if f.Line > 0 {
			file = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		if *md {
			fmt.Fprintf(stdout, "| %s | %s | %s | %s | `%s` | %s |\n", f.Status, f.Package, f.Version, f.Fixed, file, strings.ReplaceAll(f.Detail, "|", `\|`))
			continue
		}
		switch f.Status {
		case scan.ExposedPatched:
			fmt.Fprintf(stdout, "%-18s  %s  %s\n", f.Status, file, f.Detail)
		default:
			fmt.Fprintf(stdout, "%-18s  %s %s (fixed in %s)  %s  %s\n", f.Status, f.Package, f.Version, f.Fixed, file, f.Detail)
		}
	}
	fmt.Fprintf(stderr, "%d affected version(s), %d finding(s); advisory %s\n", affected, len(all), scan.AdvisoryID)
	if *ci && affected > 0 {
		return 2
	}
	return 0
}
