package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSummaryFromFile(t *testing.T) {
	var out bytes.Buffer
	path := filepath.Join("..", "..", "..", "testdata", "golden", "report-minimal.json")
	if code := run([]string{path}, &out, &out); code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	want := "Scan finished (status: complete)\n" +
		"  Critical 0 · High 1 · Medium 0 · Low 0 · Info 0\n" +
		"  Report: " + filepath.Join(filepath.Dir(path), "report.html") + "\n"
	if out.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out.String(), want)
	}
}

func TestSummaryFromOutputDir(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "golden", "report-minimal.json"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	older := filepath.Join(root, "host-1")
	newer := filepath.Join(root, "host-2")
	for _, d := range []string{older, newer} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "report.json"), src, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(older, "report.json"), old, old); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := run([]string{root}, &out, &out); code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "Report: "+filepath.Join(newer, "report.html")) {
		t.Fatalf("did not pick the newest report:\n%s", out.String())
	}
}

func TestSummaryMissing(t *testing.T) {
	var out bytes.Buffer
	code := run([]string{filepath.Join(t.TempDir(), "nope.json")}, &out, &out)
	if code != 1 || !strings.HasPrefix(out.String(), "cannot read report: ") {
		t.Fatalf("exit %d, output %q", code, out.String())
	}
}
