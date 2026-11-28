//go:build !linux

package sysinfo

import "server-analytic/internal/detectors"

func fillDeleted(*detectors.Proc) {}
