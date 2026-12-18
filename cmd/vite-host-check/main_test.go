package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunExamples(t *testing.T) {
	var out, errb bytes.Buffer
	code := run([]string{"-ci", "../../examples/monorepo"}, &out, &errb)
	if code != 2 {
		t.Fatalf("exit %d\n%s%s", code, out.String(), errb.String())
	}
	s := out.String()
	if !strings.Contains(s, "exposed-vulnerable") || !strings.Contains(s, "vite 8.3.6 (fixed in 8.3.7)") {
		t.Fatalf("missing finding:\n%s", s)
	}
	out.Reset()
	if code := run([]string{"-ci", "../../examples/patched"}, &out, &errb); code != 0 {
		t.Fatalf("patched exit %d\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "exposed ") {
		t.Fatalf("patched should still report the exposure:\n%s", out.String())
	}
}

func TestRanges(t *testing.T) {
	var out, errb bytes.Buffer
	if run([]string{"-ranges"}, &out, &errb) != 0 || !strings.Contains(out.String(), "vite >= 8.3.0, < 8.3.7") {
		t.Fatal(out.String())
	}
}

func TestBadDir(t *testing.T) {
	var out, errb bytes.Buffer
	if run([]string{"/nonexistent-dir-xyz"}, &out, &errb) != 1 {
		t.Fatal("expected 1")
	}
}
