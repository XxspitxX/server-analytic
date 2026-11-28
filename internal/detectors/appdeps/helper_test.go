package appdeps

import (
	"server-analytic/internal/detectors"
	"server-analytic/internal/inventory"
)

func detectortestInventory(env *detectors.Env) *inventory.Collector {
	return inventory.NewCollector(env.FS, inventory.Options{Host: env.Host, SkipOS: true, AppRoots: []string{"/srv", "/usr/local"}})
}
