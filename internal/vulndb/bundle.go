package vulndb

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// MaxBundleBytes limita el tamaño total leído de un paquete (protege a 32 bits).
const MaxBundleBytes = 1 << 30

// Bundle es un paquete .sadb leído y verificado (contenido comprimido en memoria).
type Bundle struct {
	Manifest Manifest
	files    map[string][]byte // ruta → contenido tal cual en el tar (.zst)
}

// ReadBundle lee el tar del paquete y verifica las reglas 1–4 del contrato en orden:
// firma, format_version, min_tool_version y sha256/size. La regla 5 (abrir bbolt) la
// verifica Import/Verify al descomprimir.
func ReadBundle(p, pubKey, toolVersion string) (*Bundle, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	entries := map[string][]byte{}
	tr := tar.NewReader(io.LimitReader(f, MaxBundleBytes))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: tar ilegible: %v", ErrCorrupt, err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		name := path.Clean(h.Name)
		// path.Clean("..") == ".." no empieza por "../" ni "/": hay que rechazarlo aparte, igual
		// que "." y cualquier escape; así el guard cumple su invariante (sin traversal).
		if name == ".." || name == "." || strings.HasPrefix(name, "../") || strings.HasPrefix(name, "/") {
			return nil, fmt.Errorf("%w: ruta inválida en el paquete: %s", ErrCorrupt, h.Name)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrCorrupt, err)
		}
		entries[name] = b
	}
	man, ok1 := entries[FileManifest]
	sig, ok2 := entries[FileSignature]
	if !ok1 || !ok2 {
		return nil, fmt.Errorf("%w: falta manifest.json o su firma", ErrSignature)
	}
	// 1. Firma.
	if err := VerifySignature(pubKey, man, sig); err != nil {
		return nil, err
	}
	b := &Bundle{files: entries}
	if err := json.Unmarshal(man, &b.Manifest); err != nil {
		return nil, fmt.Errorf("%w: manifest inválido: %v", ErrCorrupt, err)
	}
	// 2. Formato.
	if b.Manifest.FormatVersion < FormatVersionMin || b.Manifest.FormatVersion > FormatVersionMax {
		return nil, fmt.Errorf("%w: %d (soportado %d–%d)", ErrFormat, b.Manifest.FormatVersion, FormatVersionMin, FormatVersionMax)
	}
	// 3. Versión mínima de la herramienta.
	if b.Manifest.MinToolVersion != "" && versionLess(toolVersion, b.Manifest.MinToolVersion) {
		return nil, fmt.Errorf("%w: requiere %s, esta es %s", ErrToolVersion, b.Manifest.MinToolVersion, toolVersion)
	}
	// 4. Hashes y tamaños.
	for _, fe := range b.Manifest.Files {
		data, ok := entries[fe.Path]
		if !ok {
			return nil, fmt.Errorf("%w: falta %s", ErrHash, fe.Path)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != fe.SHA256 || int64(len(data)) != fe.Size {
			return nil, fmt.Errorf("%w: %s", ErrHash, fe.Path)
		}
	}
	return b, nil
}

// Decompressed devuelve el contenido descomprimido de los archivos del manifest,
// indexados por su nombre sin ".zst".
func (b *Bundle) Decompressed() (map[string][]byte, error) {
	dec, err := zstd.NewReader(nil, zstd.WithDecoderMaxMemory(MaxBundleBytes))
	if err != nil {
		return nil, err
	}
	defer dec.Close()
	out := map[string][]byte{}
	for _, fe := range b.Manifest.Files {
		raw := b.files[fe.Path]
		name := fe.Path
		if strings.HasSuffix(name, ".zst") {
			d, err := dec.DecodeAll(raw, nil)
			if err != nil {
				return nil, fmt.Errorf("%w: %s: %v", ErrCorrupt, fe.Path, err)
			}
			raw = d
			name = strings.TrimSuffix(name, ".zst")
		}
		out[name] = raw
	}
	return out, nil
}

// Raw devuelve un archivo del paquete tal cual (manifest y firma incluidos).
func (b *Bundle) Raw(name string) ([]byte, bool) { d, ok := b.files[name]; return d, ok }

// WriteBundle empaqueta archivos (ya comprimidos si corresponde) en un tar. Lo usan el
// builder y las pruebas; files debe incluir manifest.json y su firma.
func WriteBundle(w io.Writer, files map[string][]byte, order []string) error {
	tw := tar.NewWriter(w)
	for _, name := range order {
		data := files[name]
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
			return err
		}
		if _, err := io.Copy(tw, bytes.NewReader(data)); err != nil {
			return err
		}
	}
	return tw.Close()
}
