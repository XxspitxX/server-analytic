//go:build integration

package make_test

import (
	"os/exec"
	"testing"
)

func TestMakeMenu(t *testing.T) {
	cmd := exec.Command("sh", "tests/make/menu_test.sh")
	cmd.Dir = "../.."
	out, err := cmd.CombinedOutput()
	t.Log(string(out))
	if err != nil {
		t.Fatal(err)
	}
}
