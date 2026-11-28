//go:build !linux

package provenance

import rs "server-analytic/pkg/reportschema"

type rpmEntry struct {
	digest string
	algo   int
}

// osOwner: fuera de Linux no hay base de hashes del gestor que leer; la pertenencia queda
// como no verificable.
func (r *Resolver) osOwner(_, pkg string) Owner {
	return Owner{Kind: rs.OwnerOSPackage, Name: pkg, Version: r.OSVersions[pkg], Integrity: rs.IntegrityUnverifiable}
}
