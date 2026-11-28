//go:build !windows

package inspect

import (
	"context"
	"runtime"
	"strings"

	"server-analytic/internal/sysexec"
)

// SystemSignature verifica la firma en macOS con codesign (comando de solo lectura de la lista
// cerrada de sysexec, con la ruta como argumento separado). En Linux no hay firma de binarios.
func SystemSignature(ctx context.Context, path string) Signature {
	if runtime.GOOS != "darwin" {
		return Signature{Status: "not_applicable", Detail: "Linux no firma los binarios: se usa la integridad del paquete dueño."}
	}
	return codesign(ctx, sysexec.New(), path)
}

// runner es lo que necesita codesign (sysexec.Runner o un falso en las pruebas).
type runner interface {
	Run(ctx context.Context, id string, args ...string) ([]byte, error)
}

func codesign(ctx context.Context, r runner, path string) Signature {
	if _, err := r.Run(ctx, "codesign-verify", "--verify", "--strict", path); err != nil {
		msg := err.Error()
		if strings.Contains(msg, "not signed at all") {
			return Signature{Status: "unsigned"}
		}
		return Signature{Status: "invalid", Detail: lastLine(msg)}
	}
	out, err := r.Run(ctx, "spctl-assess", "-a", "-vv", "-t", "exec", path)
	sig := Signature{Status: "valid"}
	for _, l := range strings.Split(string(out)+"\n"+errText(err), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "origin="); ok {
			sig.Signer = v
		}
	}
	return sig
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, "\n"); i >= 0 {
		return s[i+1:]
	}
	return s
}
