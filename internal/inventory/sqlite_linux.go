//go:build linux

package inventory

// Driver "sqlite" en Go puro (sin cgo) que go-rpmdb usa para leer rpmdb.sqlite
// (RHEL/Rocky/Alma/Fedora/Amazon Linux 2023 y posteriores).
import _ "modernc.org/sqlite" // registra el driver "sqlite" para database/sql (rpmdb.sqlite)
