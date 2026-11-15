package tutil

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// PublicKeyPKIX and PublicKeyPKCS1 select RSA public-key PEM encodings.
const (
	PublicKeyPKIX  = iota // PKIX SubjectPublicKeyInfo (SPKI)
	PublicKeyPKCS1        // ANSI PKCS #1 RSAPublicKey
)

// PrivateKeyPKCS1 and PrivateKeyPKCS8 select RSA private-key PEM encodings.
const (
	PrivateKeyPKCS1 = iota // ANSI PKCS #1 RSAPrivateKey
	PrivateKeyPKCS8        // PKCS #8 PrivateKeyInfo
)

var (
	rsaKeyTypeMutex sync.RWMutex

	rsaPublicKeyType  = PublicKeyPKCS1
	rsaPrivateKeyType = PrivateKeyPKCS1
)

// ResetRsaKeyType configures the default PEM encodings used when
// RSAKeyGenerator and RSAKeyGeneratorTo write key files.
// It is safe for concurrent use. Invalid selectors return an error and leave
// the current configuration unchanged.
func ResetRsaKeyType(publicKeyType int, privateKeyType int) error {
	if publicKeyType != PublicKeyPKCS1 && publicKeyType != PublicKeyPKIX {
		return fmt.Errorf("tutil: RSA public key encoding must be 0 or 1, got %d", publicKeyType)
	}

	if privateKeyType != PrivateKeyPKCS1 && privateKeyType != PrivateKeyPKCS8 {
		return fmt.Errorf("tutil: RSA private key encoding must be 0 or 1, got %d", privateKeyType)
	}

	rsaKeyTypeMutex.Lock()
	defer rsaKeyTypeMutex.Unlock()

	rsaPublicKeyType = publicKeyType
	rsaPrivateKeyType = privateKeyType

	return nil
}

// RSAKeyGenerator generates an RSA key pair and writes private.pem and public.pem to the current working directory.
func RSAKeyGenerator(bits int) error {
	return RSAKeyGeneratorTo(".", bits)
}

// RSAKeyGeneratorTo writes a new RSA key pair into dir without replacing existing paths.
// bits must be at least 1024; new deployments should use at least 2048 bits.
// The private file uses mode 0o600. On failure, newly created files are removed
// when possible, and cleanup errors are retained. The two files are not published atomically.
func RSAKeyGeneratorTo(dir string, bits int) (err error) {
	if bits < 1024 {
		return fmt.Errorf("tutil: RSA key size must be at least 1024 bits, got %d", bits)
	}

	rsaKeyTypeMutex.RLock()
	publicKeyType, privateKeyType := rsaPublicKeyType, rsaPrivateKeyType
	rsaKeyTypeMutex.RUnlock()

	privateKey, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return fmt.Errorf("tutil: generate RSA key pair: %w", err)
	}

	privatePemType := "RSA PRIVATE KEY"
	privateDER := x509.MarshalPKCS1PrivateKey(privateKey)
	if privateKeyType == PrivateKeyPKCS8 {
		privatePemType = "PRIVATE KEY"
		privateDER, err = x509.MarshalPKCS8PrivateKey(privateKey)
		if err != nil {
			return fmt.Errorf("tutil: marshal RSA private key: %w", err)
		}
	}

	publicKey := privateKey.PublicKey
	publicPemType := "RSA PUBLIC KEY"
	publicDER := x509.MarshalPKCS1PublicKey(&publicKey)
	if publicKeyType == PublicKeyPKIX {
		publicPemType = "PUBLIC KEY"
		publicDER, err = x509.MarshalPKIXPublicKey(&publicKey)
		if err != nil {
			return fmt.Errorf("tutil: marshal RSA public key: %w", err)
		}
	}

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("tutil: create RSA key directory: %w", err)
	}

	// Exclusive creation preserves existing files and rejects symlink targets.
	privatePath := filepath.Join(dir, "private.pem")
	privateFile, err := os.OpenFile(privatePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("tutil: create RSA private key file: %w", err)
	}

	generated := false
	defer func() {
		privateFile.Close()
		if !generated {
			err = errors.Join(err, os.Remove(privatePath))
		}
	}()

	publicPath := filepath.Join(dir, "public.pem")
	publicFile, err := os.OpenFile(publicPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return fmt.Errorf("tutil: create RSA public key file: %w", err)
	}

	defer func() {
		publicFile.Close()
		if !generated {
			err = errors.Join(err, os.Remove(publicPath))
		}
	}()

	privateBlock := pem.Block{Type: privatePemType, Bytes: privateDER}
	if err := pem.Encode(privateFile, &privateBlock); err != nil {
		return fmt.Errorf("tutil: write RSA private key: %w", err)
	}

	publicBlock := pem.Block{Type: publicPemType, Bytes: publicDER}
	if err := pem.Encode(publicFile, &publicBlock); err != nil {
		return fmt.Errorf("tutil: write RSA public key: %w", err)
	}

	// Successful generation requires both writes and both explicit closes to succeed.
	if err := privateFile.Close(); err != nil {
		return fmt.Errorf("tutil: close RSA private key file: %w", err)
	}

	if err := publicFile.Close(); err != nil {
		return fmt.Errorf("tutil: close RSA public key file: %w", err)
	}

	generated = true

	return nil
}

// RsaEncrypt encrypts plaintext using RSAES-OAEP with SHA-256.
// key must contain a PEM-encoded RSA public key.
func RsaEncrypt(plaintext, key []byte) ([]byte, error) {
	block, err := decodeRSAPEM(key)
	if err != nil {
		return nil, err
	}

	publicKey, err := parseRSAPublicKey(block)
	if err != nil {
		return nil, err
	}

	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, publicKey, plaintext, nil)
	if err != nil {
		return nil, err
	}

	return ciphertext, nil
}

// RsaDecrypt decrypts ciphertext using RSAES-OAEP with SHA-256.
// key must contain a PEM-encoded RSA private key.
func RsaDecrypt(ciphertext, key []byte) ([]byte, error) {
	block, err := decodeRSAPEM(key)
	if err != nil {
		return nil, err
	}

	privateKey, err := parseRSAPrivateKey(block)
	if err != nil {
		return nil, err
	}

	plaintext, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, privateKey, ciphertext, nil)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}

// RsaSignature returns an RSASSA-PKCS1-v1_5 signature over the SHA-256 digest of message.
// key must contain a PEM-encoded RSA private key.
func RsaSignature(message, key []byte) ([]byte, error) {
	block, err := decodeRSAPEM(key)
	if err != nil {
		return nil, err
	}

	privateKey, err := parseRSAPrivateKey(block)
	if err != nil {
		return nil, err
	}

	digest := sha256.Sum256(message)

	return rsa.SignPKCS1v15(rand.Reader, privateKey, crypto.SHA256, digest[:])
}

// RsaSignatureVerify reports whether sign is a valid RSASSA-PKCS1-v1_5 signature
// over the SHA-256 digest of message for the PEM-encoded public key in key.
func RsaSignatureVerify(message, sign, key []byte) (bool, error) {
	block, err := decodeRSAPEM(key)
	if err != nil {
		return false, err
	}

	publicKey, err := parseRSAPublicKey(block)
	if err != nil {
		return false, err
	}

	digest := sha256.Sum256(message)

	err = rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, digest[:], sign)
	if err != nil {
		return false, err
	}

	return true, nil
}

// decodeRSAPEM decodes and returns the first PEM block in key, or an error if
// the PEM data is empty or malformed.
func decodeRSAPEM(key []byte) (*pem.Block, error) {
	block, _ := pem.Decode(key)
	if block == nil {
		return nil, errors.New("tutil: RSA key must contain a valid PEM block")
	}

	return block, nil
}

// parseRSAPublicKey selects PKIX or PKCS #1 from the PEM type, with legacy DER fallback.
// If both fallback formats fail, the final parsing error remains inspectable.
func parseRSAPublicKey(block *pem.Block) (*rsa.PublicKey, error) {
	switch block.Type {
	case "PUBLIC KEY":
		return parsePKIXRSAPublicKey(block.Bytes)
	case "RSA PUBLIC KEY":
		return x509.ParsePKCS1PublicKey(block.Bytes)
	}

	publicKey, err := parsePKIXRSAPublicKey(block.Bytes)
	if err == nil {
		return publicKey, nil
	}

	publicKey, err = x509.ParsePKCS1PublicKey(block.Bytes)
	if err == nil {
		return publicKey, nil
	}

	return nil, fmt.Errorf("tutil: parse RSA public key from PEM block %q: %w", block.Type, err)
}

// parseRSAPrivateKey selects PKCS #8 or PKCS #1 from the PEM type, with legacy DER fallback.
// If both fallback formats fail, the final parsing error remains inspectable.
func parseRSAPrivateKey(block *pem.Block) (*rsa.PrivateKey, error) {
	switch block.Type {
	case "PRIVATE KEY":
		return parsePKCS8RSAPrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	}

	privateKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err == nil {
		return privateKey, nil
	}

	privateKey, err = parsePKCS8RSAPrivateKey(block.Bytes)
	if err == nil {
		return privateKey, nil
	}

	return nil, fmt.Errorf("tutil: parse RSA private key from PEM block %q: %w", block.Type, err)
}

// parsePKIXRSAPublicKey parses an SPKI public key and rejects non-RSA keys.
func parsePKIXRSAPublicKey(der []byte) (*rsa.PublicKey, error) {
	publicInterface, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}

	publicKey, ok := publicInterface.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("tutil: RSA public key must have type *rsa.PublicKey, got %T", publicInterface)
	}

	return publicKey, nil
}

// parsePKCS8RSAPrivateKey parses a PKCS #8 private key and rejects non-RSA keys.
func parsePKCS8RSAPrivateKey(der []byte) (*rsa.PrivateKey, error) {
	privateInterface, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}

	privateKey, ok := privateInterface.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("tutil: RSA private key must have type *rsa.PrivateKey, got %T", privateInterface)
	}

	return privateKey, nil
}
