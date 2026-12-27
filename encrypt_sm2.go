package tutil

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/emmansun/gmsm/sm2"
)

// Sm2Decrypt decrypts non-empty SM2 ciphertext in uncompressed C1C3C2 format.
// hexPrivateKey accepts 1 to 64 hex digits, including legacy keys without leading zeros.
// Invalid encodings, curve points, private scalars, or authentication tags return an error.
func Sm2Decrypt(ciphertext []byte, hexPrivateKey string) ([]byte, error) {
	if len(ciphertext) < 98 {
		return nil, errors.New("tutil: SM2 ciphertext must contain at least 98 bytes")
	}

	if ciphertext[0] != 0x04 {
		return nil, errors.New("tutil: SM2 ciphertext must use an uncompressed point with prefix 0x04")
	}

	if len(hexPrivateKey) == 0 || len(hexPrivateKey) > 64 {
		return nil, errors.New("tutil: SM2 private key must contain 1 to 64 hexadecimal digits")
	}

	// Older key generators omitted leading zero digits, including a half byte.
	if len(hexPrivateKey)%2 != 0 {
		hexPrivateKey = "0" + hexPrivateKey
	}

	privateKeyBytes, err := hex.DecodeString(hexPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("tutil: decode SM2 private key: %w", err)
	}

	keyBytes := make([]byte, 32)
	copy(keyBytes[len(keyBytes)-len(privateKeyBytes):], privateKeyBytes)

	privateKey, err := sm2.NewPrivateKey(keyBytes)
	if err != nil {
		return nil, fmt.Errorf("tutil: parse SM2 private key: %w", err)
	}

	plaintext, err := sm2.Decrypt(privateKey, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("tutil: decrypt SM2 ciphertext: %w", err)
	}

	return plaintext, nil
}

// Sm2Encrypt encrypts non-empty plaintext as uncompressed C1C3C2 ciphertext.
// hexPublicKey accepts 64 coordinate bytes, optionally preceded by 0x04, encoded as hex.
// Malformed encodings and points outside the SM2 curve return an error.
func Sm2Encrypt(plaintext []byte, hexPublicKey string) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, errors.New("tutil: SM2 plaintext must not be empty")
	}

	if len(hexPublicKey) != 128 && len(hexPublicKey) != 130 {
		return nil, errors.New("tutil: SM2 public key must contain 128 hexadecimal digits or 130 digits with prefix 04")
	}

	publicKeyBytes, err := hex.DecodeString(hexPublicKey)
	if err != nil {
		return nil, fmt.Errorf("tutil: decode SM2 public key: %w", err)
	}

	if len(publicKeyBytes) == 64 {
		publicKeyBytes = append([]byte{0x04}, publicKeyBytes...)
	}

	publicKey, err := sm2.NewPublicKey(publicKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("tutil: parse SM2 public key: %w", err)
	}

	options := sm2.NewPlainEncrypterOpts(sm2.MarshalUncompressed, sm2.C1C3C2)
	ciphertext, err := sm2.Encrypt(rand.Reader, publicKey, plaintext, options)
	if err != nil {
		return nil, fmt.Errorf("tutil: encrypt SM2 plaintext: %w", err)
	}

	return ciphertext, nil
}

// GenSm2KeyPair generates an SM2 key pair using crypto/rand.
// It returns a 64-digit private scalar and a 130-digit uncompressed public key in hex.
func GenSm2KeyPair() (string, string, error) {
	privateKey, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("tutil: generate SM2 key pair: %w", err)
	}

	publicKey, err := sm2.PublicKeyToECDH(&privateKey.PublicKey)
	if err != nil {
		return "", "", fmt.Errorf("tutil: encode SM2 public key: %w", err)
	}

	hexPrivateKey := hex.EncodeToString(privateKey.D.FillBytes(make([]byte, 32)))
	hexPublicKey := hex.EncodeToString(publicKey.Bytes())

	return hexPrivateKey, hexPublicKey, nil
}
