//go:build !windows && !darwin

package inventory

import (
	"context"

	"server-analytic/internal/sysfs"
)

// platformPackages devuelve paquetes específicos de la plataforma no cubiertos por SCALIBR.
func platformPackages(context.Context, *sysfs.FS) []Component { return nil }
