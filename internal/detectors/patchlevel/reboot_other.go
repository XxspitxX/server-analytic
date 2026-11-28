//go:build !windows

package patchlevel

func windowsRebootPending() (bool, string) { return false, "" }
