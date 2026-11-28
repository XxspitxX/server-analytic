package apply

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// QuarantineEntry registra un archivo movido a cuarentena (salvaguarda 9: nunca se borra).
type QuarantineEntry struct {
	OriginalPath string `json:"original_path"`
	SHA256       string `json:"sha256"`
	Mode         string `json:"mode"`
	StoredAs     string `json:"stored_as"`
}

// quarantineFile mueve p a <dir>/<sha256>.bin con permisos 0400. Si es otro sistema de
// archivos, copia, sincroniza y verifica el hash antes de quitar el original.
func quarantineFile(p, dir string, toolDirs []string) (QuarantineEntry, error) {
	if err := ValidateQuarantinePath(p, toolDirs); err != nil {
		return QuarantineEntry{}, err
	}
	st, err := os.Lstat(p)
	if err != nil {
		return QuarantineEntry{}, err
	}
	// Re-chequeo contra TOCTOU: entre ValidateQuarantinePath y aquí, un proceso local podría haber
	// sustituido p por un symlink (las rutas de malware viven en lugares escribibles). Si ya no es
	// un archivo regular, no lo hasheamos ni lo movemos (seguiría el symlink hacia, p. ej.,
	// /etc/shadow corriendo como root).
	if !st.Mode().IsRegular() {
		return QuarantineEntry{}, fmt.Errorf("%s ya no es un archivo regular: se omite la cuarentena", p)
	}
	sum, err := fileSHA256(p)
	if err != nil {
		return QuarantineEntry{}, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return QuarantineEntry{}, err
	}
	dst := filepath.Join(dir, sum+".bin")
	e := QuarantineEntry{OriginalPath: p, SHA256: sum, Mode: st.Mode().Perm().String(), StoredAs: dst}
	// El mismo contenido ya está en cuarentena (otra copia idéntica del archivo): queda guardado
	// ahí, así que basta con quitar esta copia. En Windows, renombrar sobre el destino de solo
	// lectura falla, y abrirlo para escribir también.
	if got, err := fileSHA256(dst); err == nil && got == sum {
		if err := os.Remove(p); err != nil {
			return e, fmt.Errorf("already in quarantine but could not remove the original: %w", err)
		}
		return e, nil
	}
	if err := os.Rename(p, dst); err != nil {
		// Otro dispositivo: copia verificada y luego se quita el original (sigue siendo un
		// movimiento: el contenido queda en cuarentena).
		if err := copyVerified(p, dst, sum); err != nil {
			return e, err
		}
		if err := os.Remove(p); err != nil {
			return e, fmt.Errorf("copied to quarantine but could not remove the original: %w", err)
		}
	}
	// Si p fue sustituido por un symlink en la carrera, al renombrarlo dst sería un symlink; un
	// os.Chmod lo seguiría y cambiaría los permisos de su objetivo (como root). No lo permitimos.
	if di, err := os.Lstat(dst); err == nil && di.Mode()&os.ModeSymlink != 0 {
		_ = os.Remove(dst)
		return e, fmt.Errorf("la entrada de cuarentena %s quedó como enlace simbólico: se aborta", dst)
	}
	if err := os.Chmod(dst, 0o400); err != nil {
		return e, err
	}
	if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
		return e, fmt.Errorf("%s is still present", p)
	}
	return e, nil
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p) // #nosec G304 -- ruta validada (ValidateQuarantinePath)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyVerified(src, dst, sum string) error {
	in, err := os.Open(src) // #nosec G304 -- ruta validada
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- dentro de <data-dir>/quarantine
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	got, err := fileSHA256(dst)
	if err != nil {
		return err
	}
	if got != sum {
		return errors.New("quarantine copy does not match the original")
	}
	return nil
}
