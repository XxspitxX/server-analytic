//go:build !windows

package persistence

import (
	"context"

	"server-analytic/internal/detectors"
)

func registryItems(context.Context, *detectors.Env) []Item { return nil }
