//go:build !windows

package hardening

import "server-analytic/internal/rules"

func registryValue(c rules.Check) Result {
	return Result{Status: Skip, Target: c.Key, Reason: "registro solo disponible en Windows"}
}
