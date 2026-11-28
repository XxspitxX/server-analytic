//go:build !windows

package apply

import "os"

// IsAdmin indica si el proceso corre como root.
func IsAdmin() bool { return os.Geteuid() == 0 }

// PolicyFiles son los archivos de política del servidor que deshabilitan Apply (S10).
func PolicyFiles() []string { return []string{"/etc/server-analytic/no-apply"} }
