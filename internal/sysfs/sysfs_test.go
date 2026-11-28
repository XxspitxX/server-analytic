package sysfs

import (
	"errors"
	"io/fs"
	"testing"
)

func TestDirFS(t *testing.T) {
	f := Dir("../../testdata/sysfs")
	b, err := f.ReadFile("/etc/passwd")
	if err != nil || len(b) == 0 {
		t.Fatalf("ReadFile: %v", err)
	}
	if !f.Exists("/etc/passwd") || f.Exists("/etc/shadow") {
		t.Fatal("Exists incorrecto")
	}
	if got := f.Glob("/etc/pass*"); len(got) != 1 || got[0] != "/etc/passwd" {
		t.Fatalf("Glob: %v", got)
	}
	var seen []string
	_ = f.WalkDir("/etc", func(p string, d fs.DirEntry, err error) error {
		seen = append(seen, p)
		return nil
	})
	if len(seen) != 2 || seen[1] != "/etc/passwd" {
		t.Fatalf("WalkDir rutas lógicas: %v", seen)
	}
}

func TestMaxRead(t *testing.T) {
	f := Dir("../../testdata/sysfs")
	if _, err := f.ReadFileMax("/etc/passwd", 3); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("se esperaba ErrTooLarge, got %v", err)
	}
}
