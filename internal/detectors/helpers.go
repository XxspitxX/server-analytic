package detectors

import (
	"context"
)

// RunningPackages devuelve el conjunto de paquetes del SO que tienen algún proceso
// ejecutándose (según el dueño del ejecutable).
func RunningPackages(ctx context.Context, env *Env) map[string]bool {
	out := map[string]bool{}
	inv, err := env.Inventory.Get(ctx)
	if err != nil || inv == nil {
		return out
	}
	procs, _ := env.Procs(ctx)
	for _, p := range procs {
		if pkg := inv.FileOwner[p.Exe]; pkg != "" {
			out[pkg] = true
		}
	}
	return out
}

// ExposedPackages devuelve los paquetes cuyo proceso escucha en una dirección no loopback.
func ExposedPackages(ctx context.Context, env *Env) map[string]bool {
	out := map[string]bool{}
	inv, err := env.Inventory.Get(ctx)
	if err != nil || inv == nil {
		return out
	}
	procs, _ := env.Procs(ctx)
	byPID := map[int32]string{}
	for _, p := range procs {
		byPID[p.PID] = p.Exe
	}
	socks, _ := env.Sockets(ctx)
	for _, s := range socks {
		if s.State != "LISTEN" || IsLoopback(s.LocalAddr) {
			continue
		}
		if pkg := inv.FileOwner[byPID[s.PID]]; pkg != "" {
			out[pkg] = true
		}
	}
	return out
}
