package dbbuilder

import (
	"os"
	"path/filepath"
	"testing"

	"server-analytic/internal/vulndb"
)

func runSign(t *testing.T, args ...string) error {
	t.Helper()
	c := signCmd()
	c.SetArgs(args)
	c.SetOut(os.Stderr)
	c.SetErr(os.Stderr)
	return c.Execute()
}

func TestSignCommand(t *testing.T) {
	dir := t.TempDir()
	pub, priv, err := vulndb.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "release.key")
	if err := os.WriteFile(key, []byte(priv), 0o600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "SHA256SUMS")
	data := []byte("abc  bin/server-analytic_linux_amd64\n")
	if err := os.WriteFile(file, data, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := runSign(t, "--key", key, file); err != nil {
		t.Fatalf("sign: %v", err)
	}
	sig, err := os.ReadFile(file + ".minisig")
	if err != nil {
		t.Fatal(err)
	}
	if err := vulndb.VerifySignature(pub, data, sig); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}

	// Does not overwrite an existing signature without --force.
	if err := runSign(t, "--key", key, file); err == nil {
		t.Fatal("expected an error when the signature already exists")
	}
	if err := runSign(t, "--key", key, "--force", file); err != nil {
		t.Fatalf("sign --force: %v", err)
	}

	// Missing key.
	if err := runSign(t, "--key", filepath.Join(dir, "missing.key"), "--force", file); err == nil {
		t.Fatal("expected an error with a missing key")
	}
	// Missing file.
	if err := runSign(t, "--key", key, filepath.Join(dir, "missing")); err == nil {
		t.Fatal("expected an error with a missing file")
	}
}
