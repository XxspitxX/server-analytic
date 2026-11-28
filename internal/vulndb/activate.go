package vulndb

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"

	"server-analytic/internal/outfs"
)

// Dir devuelve el directorio de la base dentro del data-dir.
func Dir(dataDir string) string { return filepath.Join(dataDir, "vulndb") }

// ActiveDir devuelve el directorio de la base activa.
func ActiveDir(dataDir string) string { return filepath.Join(Dir(dataDir), "active") }

// stage descomprime el paquete en un staging dentro del data-dir y valida la regla 5
// (abrir bbolt en solo lectura). Devuelve la ruta del staging.
func stage(w *outfs.Writer, dataDir string, b *Bundle) (string, error) {
	files, err := b.Decompressed()
	if err != nil {
		return "", err
	}
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	staging := filepath.Join(Dir(dataDir), ".staging-"+hex.EncodeToString(rnd[:]))
	if err := w.MkdirAll(staging); err != nil {
		return "", err
	}
	man, _ := b.Raw(FileManifest)
	sig, _ := b.Raw(FileSignature)
	files[FileManifest] = man
	files[FileSignature] = sig
	for name, data := range files {
		if err := w.WriteFileAtomic(filepath.Join(staging, filepath.FromSlash(name)), data); err != nil {
			_ = w.RemoveAll(staging)
			return "", err
		}
	}
	// 5. bbolt legible.
	db, err := bolt.Open(filepath.Join(staging, FileVulns), 0o600, &bolt.Options{ReadOnly: true, Timeout: 5 * time.Second})
	if err != nil {
		_ = w.RemoveAll(staging)
		return "", fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	if err := db.View(func(tx *bolt.Tx) error {
		if tx.Bucket(BucketPkg) == nil {
			return fmt.Errorf("falta el bucket pkg")
		}
		return nil
	}); err != nil {
		_ = db.Close()
		_ = w.RemoveAll(staging)
		return "", fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	_ = db.Close()
	return staging, nil
}

// Verify verifica un paquete completo (reglas 1–5) sin activarlo.
func Verify(w *outfs.Writer, dataDir, bundlePath, pubKey, toolVersion string) (*Manifest, error) {
	b, err := ReadBundle(bundlePath, pubKey, toolVersion)
	if err != nil {
		return nil, err
	}
	staging, err := stage(w, dataDir, b)
	if err != nil {
		return nil, err
	}
	_ = w.RemoveAll(staging)
	return &b.Manifest, nil
}

// Import verifica y activa un paquete de forma atómica:
// staging → (active → previous) → (staging → active). Si algo falla, la base activa no
// cambia. "previous" se borra solo en la siguiente importación exitosa.
func Import(w *outfs.Writer, dataDir, bundlePath, pubKey, toolVersion string) (*Manifest, error) {
	b, err := ReadBundle(bundlePath, pubKey, toolVersion)
	if err != nil {
		return nil, err
	}
	staging, err := stage(w, dataDir, b)
	if err != nil {
		return nil, err
	}
	active := ActiveDir(dataDir)
	previous := filepath.Join(Dir(dataDir), "previous")
	if _, err := os.Stat(active); err == nil {
		if _, err := os.Stat(previous); err == nil {
			if err := w.RemoveAll(previous); err != nil {
				_ = w.RemoveAll(staging)
				return nil, err
			}
		}
		if err := w.Rename(active, previous); err != nil {
			_ = w.RemoveAll(staging)
			return nil, err
		}
	}
	if err := w.Rename(staging, active); err != nil {
		// Revertir.
		_ = w.Rename(previous, active)
		_ = w.RemoveAll(staging)
		return nil, err
	}
	return &b.Manifest, nil
}
