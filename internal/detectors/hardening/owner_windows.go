//go:build windows

package hardening

import (
	"os"

	"server-analytic/internal/detectors"
)

func ownerName(*detectors.Env, os.FileInfo) string { return "" }
