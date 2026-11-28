package provenance

import (
	"encoding/hex"
	"strings"

	rs "server-analytic/pkg/reportschema"
)

// maven verifica un jar de ~/.m2/repository contra su <archivo>.sha1 hermano.
func (r *Resolver) maven(p string) (Owner, bool) {
	i := strings.Index(p, "/.m2/repository/")
	if i < 0 {
		return Owner{}, false
	}
	parts := strings.Split(p[i+len("/.m2/repository/"):], "/")
	if len(parts) < 4 {
		return Owner{}, false
	}
	ver := parts[len(parts)-2]
	art := parts[len(parts)-3]
	group := strings.Join(parts[:len(parts)-3], ".")
	o := Owner{Kind: rs.OwnerCache, Ecosystem: "Maven", Name: group + ":" + art, Version: ver, Integrity: rs.IntegrityUnverifiable}
	b, err := r.FS.ReadFileMax(p+".sha1", 4096)
	if err != nil {
		return o, true
	}
	want := strings.ToLower(strings.Fields(string(b) + " ")[0])
	if len(want) != 40 {
		return o, true
	}
	sum, ok := r.fileHash(p, newSHA1())
	o.Integrity = integrity(ok, ok && hex.EncodeToString(sum) == want)
	return o, true
}
