package patchlevel

import (
	"os"
	"path/filepath"
	"testing"

	"server-analytic/internal/detectors"
	"server-analytic/internal/inventory"
	"server-analytic/internal/sysfs"
)

// fakeInventory crea un árbol con una base apk mínima para simular un paquete instalado.
func fakeInventory(t *testing.T, env *detectors.Env, name, version string) *inventory.Collector {
	root := t.TempDir()
	p := filepath.Join(root, "lib/apk/db/installed")
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	_ = os.WriteFile(p, []byte("P:"+name+"\nV:"+version+"\n\n"), 0o644)
	return inventory.NewCollector(sysfs.Dir(root), inventory.Options{Host: env.Host, SkipApps: true})
}
