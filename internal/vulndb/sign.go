package vulndb

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/jedisct1/go-minisign"
	"golang.org/x/crypto/blake2b"
)

// GenerateKey genera un par de llaves minisign SIN cifrar.
// Devuelve la llave pública (una línea base64, formato minisign) y el archivo de llave
// privada completo (con comentario no confiable). Se usa en la estación de construcción y
// en pruebas; el escáner solo verifica.
func GenerateKey() (pub string, priv string, err error) {
	pk, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	var keyID [8]byte
	if _, err := rand.Read(keyID[:]); err != nil {
		return "", "", err
	}
	// Formato secreto minisign: sigalg(2) kdfalg(2) cksumalg(2) salt(32) ops(8) mem(8)
	// keyid(8) seckey(64) checksum(32). KDF "\0\0" = sin cifrar.
	buf := make([]byte, 0, 158)
	buf = append(buf, 'E', 'd', 0, 0, 'B', '2')
	buf = append(buf, make([]byte, 32+8+8)...)
	buf = append(buf, keyID[:]...)
	buf = append(buf, sk...)
	h, _ := blake2b.New256(nil)
	h.Write([]byte{'E', 'd'})
	h.Write(keyID[:])
	h.Write(sk)
	buf = append(buf, h.Sum(nil)...)
	priv = "untrusted comment: server-analytic vulndb secret key\n" + base64.StdEncoding.EncodeToString(buf) + "\n"

	pubBin := append([]byte{'E', 'd'}, keyID[:]...)
	pubBin = append(pubBin, pk...)
	pub = base64.StdEncoding.EncodeToString(pubBin)
	return pub, priv, nil
}

// Sign firma data con la llave privada (contenido del archivo .key) y devuelve el .minisig.
func Sign(privFile string, data []byte, trusted string) ([]byte, error) {
	sk, err := minisign.DecodePrivateKey(privFile)
	if err != nil {
		return nil, fmt.Errorf("llave privada inválida: %w", err)
	}
	sig, err := sk.Sign(data, minisign.SignOptions{
		UntrustedComment: "signature from server-analytic-db",
		TrustedComment:   trusted,
		Hashed:           true,
	})
	if err != nil {
		return nil, err
	}
	return sig.Encode(), nil
}

// VerifySignature verifica data contra el .minisig con la llave pública (una línea base64).
func VerifySignature(pubKey string, data, sig []byte) error {
	pubKey = strings.TrimSpace(pubKey)
	if pubKey == "" {
		return ErrNoPubKey
	}
	// Admite el archivo .pub completo (con comentario) o solo la línea base64.
	if lines := strings.Split(pubKey, "\n"); len(lines) > 1 {
		pubKey = strings.TrimSpace(lines[len(lines)-1])
	}
	pk, err := minisign.NewPublicKey(pubKey)
	if err != nil {
		return fmt.Errorf("%w: llave pública inválida: %v", ErrSignature, err)
	}
	s, err := minisign.DecodeSignature(string(sig))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSignature, err)
	}
	ok, err := pk.Verify(data, s)
	if err != nil || !ok {
		return fmt.Errorf("%w: %v", ErrSignature, err)
	}
	return nil
}
