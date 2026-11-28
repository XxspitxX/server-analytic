package inventory

import (
	"os"
	"path/filepath"
	"testing"

	"server-analytic/internal/sysfs"
)

func parseGoBinaryReal(t *testing.T) []Component {
	exe, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	return parseGoBinary(sysfs.Dir(filepath.Dir(exe)), "/"+filepath.Base(exe))
}
