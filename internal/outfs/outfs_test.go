package outfs

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
)

func TestRejectsOutsideRoot(t *testing.T) {
	root := t.TempDir()
	w, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		filepath.Join(root, "..", "evil.txt"),
		"/etc/passwd-test",
		filepath.Join(root, "a", "..", "..", "x"),
	} {
		if err := w.WriteFileAtomic(p, []byte("x")); !errors.Is(err, ErrOutsideRoot) {
			t.Errorf("%s: se esperaba ErrOutsideRoot, got %v", p, err)
		}
	}
}

func TestRejectsSymlinkEscape(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks requieren privilegios en Windows")
	}
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	w, _ := New(root)
	if err := w.WriteFileAtomic(filepath.Join(root, "link", "x.txt"), []byte("x")); !errors.Is(err, ErrOutsideRoot) {
		t.Fatalf("symlink que escapa debe rechazarse, got %v", err)
	}
}

func TestPermissions(t *testing.T) {
	root := t.TempDir()
	w, _ := New(root)
	dir := filepath.Join(root, "sub", "dir")
	if err := w.MkdirAll(dir); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "report.json")
	if err := w.WriteFileAtomic(f, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	a, err := w.Append(filepath.Join(dir, "findings.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = a.Write([]byte("x\n"))
	_ = a.Sync()
	_ = a.Close()
	if runtime.GOOS == "windows" {
		return
	}
	for p, want := range map[string]os.FileMode{f: 0o600, filepath.Join(dir, "findings.ndjson"): 0o600, dir: 0o700} {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != want {
			t.Errorf("%s: modo %v, want %v", p, st.Mode().Perm(), want)
		}
	}
}

func TestLock(t *testing.T) {
	root := t.TempDir()
	w, _ := New(root)
	l, err := w.Lock(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Lock(root); !errors.Is(err, ErrLocked) {
		t.Fatalf("segundo lock debe fallar con ErrLocked, got %v", err)
	}
	l.Release()
	// Lock huérfano: PID inexistente.
	if err := os.WriteFile(filepath.Join(root, ".lock"), []byte(strconv.Itoa(999999)+"\nhost\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l2, err := w.Lock(root)
	if err != nil {
		t.Fatalf("lock huérfano debe reemplazarse: %v", err)
	}
	l2.Release()
}
