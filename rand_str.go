package tutil

import "math/rand"

// randChar and randNum are the character sets used by RandCharStr and
// RandNumStr.
var (
	randChar = []byte("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
	randNum  = []byte("0123456789")
)

// RandCharStr returns length pseudo-random ASCII characters consisting of
// letters and decimal digits using math/rand. If length is less than or equal to
// zero, it returns an empty string. The result is not suitable for
// cryptographic use.
func RandCharStr(length int) string {
	if length <= 0 {
		return ""
	}

	data := make([]byte, length)

	charLen := len(randChar)

	for index := range data {
		data[index] = randChar[rand.Intn(charLen)]
	}

	return string(data)
}

// RandNumStr returns length pseudo-random decimal digits
// using math/rand. If length is less than or equal to zero, it returns an
// empty string. The result is not suitable for cryptographic use.
func RandNumStr(length int) string {
	if length <= 0 {
		return ""
	}

	data := make([]byte, length)

	digitLen := len(randNum)

	for index := range data {
		data[index] = randNum[rand.Intn(digitLen)]
	}

	return string(data)
}

// RandSourceStr returns length bytes by sampling uniformly with
// replacement from source using math/rand. If length is less than or equal to zero
// or source is empty, it returns an empty string. The result is not suitable
// for cryptographic use.
func RandSourceStr(source []byte, length int) string {
	if length <= 0 || len(source) == 0 {
		return ""
	}

	data := make([]byte, length)

	sourceLen := len(source)

	for index := range data {
		data[index] = source[rand.Intn(sourceLen)]
	}

	return string(data)
}
