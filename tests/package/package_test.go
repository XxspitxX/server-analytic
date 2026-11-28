// Package package_test runs the shell tests of scripts/package.sh (spec 002, T009).
package package_test

import (
	"os/exec"
	"runtime"
	"testing"
)

func TestPackageScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh test")
	}
	out, err := exec.Command("sh", "package_test.sh").CombinedOutput()
	if err != nil {
		t.Fatalf("package_test.sh failed: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
