package tutil

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"strings"
)

// AesEncrypt encrypts exactly one AES block without block chaining.
// plaintext must be one full AES block, and key must be 16, 24, or 32 bytes.
func AesEncrypt(plaintext, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	blockSize := block.BlockSize()
	if len(plaintext) != blockSize {
		return nil, fmt.Errorf("tutil: AES plaintext must contain %d bytes, got %d", blockSize, len(plaintext))
	}

	ciphertext := make([]byte, len(plaintext))
	block.Encrypt(ciphertext, plaintext)

	return ciphertext, nil
}

// AesDecrypt decrypts ciphertext produced by AesEncrypt.
// ciphertext must be one full AES block.
func AesDecrypt(ciphertext, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	blockSize := block.BlockSize()
	if len(ciphertext) != blockSize {
		return nil, fmt.Errorf("tutil: AES ciphertext must contain %d bytes, got %d", blockSize, len(ciphertext))
	}

	plaintext := make([]byte, len(ciphertext))
	block.Decrypt(plaintext, ciphertext)

	return plaintext, nil
}

// ZeroPadding copies plaintext and adds zeros until its length is a multiple of
// blockSize. If the length is already aligned, it appends one full block of
// zeros. It returns nil when blockSize is not positive.
// Zero padding is lossy for plaintext that already ends in zero bytes.
func ZeroPadding(plaintext []byte, blockSize int) []byte {
	if blockSize <= 0 {
		return nil
	}

	padding := blockSize - len(plaintext)%blockSize

	padded := make([]byte, len(plaintext)+padding)
	copy(padded, plaintext)

	return padded
}

// ZeroUnPadding removes trailing zero bytes from plaintext.
// It cannot distinguish padding zeros from data zeros. A zero-length input is
// returned unchanged.
func ZeroUnPadding(plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return plaintext, nil
	}

	return bytes.TrimRight(plaintext, "\x00"), nil
}

// PKCS7Padding copies data and adds PKCS #7 padding so that its length is a
// multiple of blockSize.
// It returns nil if blockSize is outside the PKCS #7 range [1, 255].
func PKCS7Padding(data []byte, blockSize int) []byte {
	if blockSize <= 0 || blockSize > 255 {
		return nil
	}

	padding := blockSize - len(data)%blockSize

	padded := make([]byte, len(data)+padding)
	copy(padded, data)
	for i := len(data); i < len(padded); i++ {
		padded[i] = byte(padding)
	}

	return padded
}

// PKCS7UnPadding removes PKCS #7 padding from paddedData.
// paddedData must be non-empty and its length must be a multiple of blockSize.
func PKCS7UnPadding(paddedData []byte, blockSize int) ([]byte, error) {
	if blockSize <= 0 || blockSize > 255 {
		return nil, errors.New("tutil: PKCS #7 block size must be between 1 and 255 bytes")
	}

	textLen := len(paddedData)
	if textLen == 0 {
		return nil, errors.New("tutil: PKCS #7 padded data must not be empty")
	}

	if textLen%blockSize != 0 {
		return nil, fmt.Errorf("tutil: PKCS #7 padded data length %d must be a multiple of block size %d", textLen, blockSize)
	}

	padLen := int(paddedData[textLen-1])
	if padLen > textLen || padLen <= 0 || padLen > blockSize {
		return nil, errors.New("tutil: PKCS #7 padding length must be between 1 and the block size")
	}

	startIndex := textLen - padLen
	paddingByte := byte(padLen)

	for index := startIndex; index < textLen; index++ {
		if paddedData[index] != paddingByte {
			return nil, errors.New("tutil: PKCS #7 padding bytes must all match the padding length")
		}
	}

	return paddedData[:startIndex], nil
}

// GetAes128Key returns a 16-byte string derived from key by truncation or
// right-padding with ASCII '0'.
// It does not perform key derivation; callers must not treat the result as a strengthened key.
func GetAes128Key(key string) string {
	if len(key) > 16 {
		return key[0:16]
	} else if len(key) < 16 {
		return fmt.Sprintf("%s%s", key, strings.Repeat("0", 16-len(key)))
	}

	return key
}

// AesEcbEncryptPKCS7 encrypts plaintext using AES in ECB mode with PKCS #7 padding.
// ECB mode provides weak confidentiality; the function exists for legacy interoperability.
func AesEcbEncryptPKCS7(plaintext, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	plaintext = PKCS7Padding(plaintext, block.BlockSize())

	ciphertext := make([]byte, len(plaintext))

	if err := ecbEncryptBlocks(block, ciphertext, plaintext); err != nil {
		return nil, err
	}

	return ciphertext, nil
}

// AesEcbDecryptPKCS7 decrypts ciphertext produced by AesEcbEncryptPKCS7 using the same key.
func AesEcbDecryptPKCS7(ciphertext, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	plaintext := make([]byte, len(ciphertext))

	if err := ecbDecryptBlocks(block, plaintext, ciphertext); err != nil {
		return nil, err
	}

	blockSize := block.BlockSize()

	plaintext, err = PKCS7UnPadding(plaintext, blockSize)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}

// AesEcbEncryptZero encrypts plaintext using AES in ECB mode after ZeroPadding.
// ECB mode provides weak confidentiality; the function exists for legacy interoperability.
func AesEcbEncryptZero(plaintext, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	plaintext = ZeroPadding(plaintext, block.BlockSize())

	ciphertext := make([]byte, len(plaintext))

	if err := ecbEncryptBlocks(block, ciphertext, plaintext); err != nil {
		return nil, err
	}

	return ciphertext, nil
}

// AesEcbDecryptZero decrypts ciphertext produced by AesEcbEncryptZero and
// removes zero padding with ZeroUnPadding.
func AesEcbDecryptZero(ciphertext, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	plaintext := make([]byte, len(ciphertext))

	if err := ecbDecryptBlocks(block, plaintext, ciphertext); err != nil {
		return nil, err
	}

	plaintext, err = ZeroUnPadding(plaintext)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}

// AesCbcEncryptPKCS7 encrypts plaintext using AES-CBC with PKCS #7 padding.
// If iv is empty, the first block of key is used as the initialization vector
// for legacy compatibility. Otherwise iv must be exactly one block long; new
// designs should supply a random IV.
func AesCbcEncryptPKCS7(plaintext, key, iv []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	blockSize := block.BlockSize()

	plaintext = PKCS7Padding(plaintext, blockSize)

	iv, err = aesCbcResolveIV(block, key, iv)
	if err != nil {
		return nil, err
	}

	blockMode := cipher.NewCBCEncrypter(block, iv)

	ciphertext := make([]byte, len(plaintext))

	if len(plaintext)%blockMode.BlockSize() != 0 {
		return nil, fmt.Errorf("tutil: AES CBC padded plaintext length %d must be a multiple of block size %d", len(plaintext), blockMode.BlockSize())
	}

	blockMode.CryptBlocks(ciphertext, plaintext)

	return ciphertext, nil
}

// AesCbcDecryptPKCS7 decrypts ciphertext produced by AesCbcEncryptPKCS7.
// key and iv are interpreted with the same rules as in AesCbcEncryptPKCS7.
func AesCbcDecryptPKCS7(ciphertext, key, iv []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	blockSize := block.BlockSize()

	iv, err = aesCbcResolveIV(block, key, iv)
	if err != nil {
		return nil, err
	}

	blockMode := cipher.NewCBCDecrypter(block, iv)

	plaintext := make([]byte, len(ciphertext))

	if len(plaintext)%blockMode.BlockSize() != 0 {
		return nil, fmt.Errorf("tutil: AES CBC ciphertext length %d must be a multiple of block size %d", len(ciphertext), blockSize)
	}

	blockMode.CryptBlocks(plaintext, ciphertext)

	plaintext, err = PKCS7UnPadding(plaintext, blockSize)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}

// AesCbcEncryptZero encrypts plaintext using AES-CBC after ZeroPadding.
// IV handling matches AesCbcEncryptPKCS7.
func AesCbcEncryptZero(plaintext, key, iv []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	blockSize := block.BlockSize()

	plaintext = ZeroPadding(plaintext, blockSize)

	iv, err = aesCbcResolveIV(block, key, iv)
	if err != nil {
		return nil, err
	}

	blockMode := cipher.NewCBCEncrypter(block, iv)

	ciphertext := make([]byte, len(plaintext))

	if len(plaintext)%blockMode.BlockSize() != 0 {
		return nil, fmt.Errorf("tutil: AES CBC padded plaintext length %d must be a multiple of block size %d", len(plaintext), blockMode.BlockSize())
	}

	blockMode.CryptBlocks(ciphertext, plaintext)

	return ciphertext, nil
}

// AesCbcDecryptZero decrypts ciphertext produced by AesCbcEncryptZero and
// removes zero padding with ZeroUnPadding.
func AesCbcDecryptZero(ciphertext, key, iv []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	blockSize := block.BlockSize()

	iv, err = aesCbcResolveIV(block, key, iv)
	if err != nil {
		return nil, err
	}

	blockMode := cipher.NewCBCDecrypter(block, iv)

	plaintext := make([]byte, len(ciphertext))

	if len(plaintext)%blockMode.BlockSize() != 0 {
		return nil, fmt.Errorf("tutil: AES CBC ciphertext length %d must be a multiple of block size %d", len(ciphertext), blockSize)
	}

	blockMode.CryptBlocks(plaintext, ciphertext)

	plaintext, err = ZeroUnPadding(plaintext)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}

// aesCbcResolveIV returns iv when it is exactly one block long, derives the
// legacy default IV from key when iv is empty, and rejects all other IV
// lengths.
func aesCbcResolveIV(block cipher.Block, key, iv []byte) ([]byte, error) {
	blockSize := block.BlockSize()
	switch {
	case len(iv) == blockSize:
		return iv, nil
	case len(iv) == 0:
		if len(key) < blockSize {
			return nil, fmt.Errorf("tutil: AES key must contain at least %d bytes to derive the default IV, got %d", blockSize, len(key))
		}

		return key[:blockSize], nil
	default:
		return nil, fmt.Errorf("tutil: AES CBC IV must contain 0 or %d bytes, got %d", blockSize, len(iv))
	}
}

// ecbEncryptBlocks encrypts source into destination using ECB mode.
// source must be block-aligned, and destination must be at least as long as source.
func ecbEncryptBlocks(block cipher.Block, destination, source []byte) error {
	blockSize := block.BlockSize()
	if blockSize <= 0 {
		return errors.New("tutil: ECB block size must be positive")
	}

	if len(source)%blockSize != 0 {
		return fmt.Errorf("tutil: ECB encryption input length %d must be a multiple of block size %d", len(source), blockSize)
	}

	if len(destination) < len(source) {
		return fmt.Errorf("tutil: ECB encryption destination length %d must be at least the source length %d", len(destination), len(source))
	}

	for len(source) > 0 {
		block.Encrypt(destination, source[:blockSize])
		source = source[blockSize:]
		destination = destination[blockSize:]
	}

	return nil
}

// ecbDecryptBlocks decrypts source into destination using ECB mode.
// source must be block-aligned, and destination must be at least as long as source.
func ecbDecryptBlocks(block cipher.Block, destination, source []byte) error {
	blockSize := block.BlockSize()
	if blockSize <= 0 {
		return errors.New("tutil: ECB block size must be positive")
	}

	if len(source)%blockSize != 0 {
		return fmt.Errorf("tutil: ECB decryption input length %d must be a multiple of block size %d", len(source), blockSize)
	}

	if len(destination) < len(source) {
		return fmt.Errorf("tutil: ECB decryption destination length %d must be at least the source length %d", len(destination), len(source))
	}

	for len(source) > 0 {
		block.Decrypt(destination, source[:blockSize])
		source = source[blockSize:]
		destination = destination[blockSize:]
	}

	return nil
}
