//go:build !windows

package accounts

import (
	"context"

	"server-analytic/internal/detectors"
)

func windowsIssues(context.Context, *detectors.Env) []Issue { return nil }
