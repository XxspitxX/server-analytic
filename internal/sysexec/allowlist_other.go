//go:build !linux && !darwin && !windows

package sysexec

func minimalEnv() []string              { return []string{"LANG=C", "LC_ALL=C"} }
func defaultAllowlist() map[string]Spec { return map[string]Spec{} }
