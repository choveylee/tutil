package tutil

import (
	"bytes"
	"database/sql/driver"
	"errors"
	"fmt"
	"time"

	"github.com/oklog/ulid/v2"
)

// Uid is a 16-byte ULID (Universally Unique Lexicographically Sortable Identifier).
// The canonical text encoding is the 26-character Crockford Base32 string returned by String.
type Uid [16]byte

// ZeroUid is the all-zero ULID used as a sentinel value.
// SQL NULL values scan as ZeroUid.
var ZeroUid = Uid(ulid.Zero)

// NewUidStr returns a newly generated ULID as a 26-character Crockford Base32 string.
// It is equivalent to calling NewUid followed by String.
func NewUidStr() string {
	return ulid.Make().String()
}

// NewUid returns a newly generated ULID using the current UTC time and default
// entropy, as defined by ulid.Make.
func NewUid() Uid {
	return Uid(ulid.Make())
}

// NewUidFromTimestamp constructs a ULID from timestamp interpreted in UTC with millisecond precision,
// using ulid.DefaultEntropy as the random source.
// Timestamps before the Unix epoch or outside the 48-bit millisecond range return ulid.ErrBigTime.
// On failure (for example, timestamp outside the representable ULID range) it returns ZeroUid and a non-nil error.
func NewUidFromTimestamp(timestamp time.Time) (Uid, error) {
	// Check the original time before integer conversion can wrap an extreme date.
	if timestamp.Before(time.Unix(0, 0)) || !timestamp.Before(time.UnixMilli(int64(ulid.MaxTime())+1)) {
		return ZeroUid, ulid.ErrBigTime
	}

	milliSeconds := ulid.Timestamp(timestamp.UTC())

	id, err := ulid.New(milliSeconds, ulid.DefaultEntropy())
	if err != nil {
		return ZeroUid, err
	}

	return Uid(id), nil
}

// NewUidStrFromTimestamp returns the canonical string representation of the
// ULID produced by NewUidFromTimestamp.
// On failure it returns an empty string and a non-nil error.
func NewUidStrFromTimestamp(timestamp time.Time) (string, error) {
	uid, err := NewUidFromTimestamp(timestamp)
	if err != nil {
		return "", err
	}

	return uid.String(), nil
}

// ParseUid parses id as a 26-character ULID string using ulid.ParseStrict.
// On failure it returns ZeroUid and a non-nil error.
func ParseUid(id string) (Uid, error) {
	uid, err := ulid.ParseStrict(id)
	if err != nil {
		return ZeroUid, err
	}

	return Uid(uid), nil
}

// ToUid parses id using ParseUid and returns ZeroUid if parsing fails.
func ToUid(id string) Uid {
	uid, _ := ParseUid(id)

	return uid
}

// Timestamp returns the UTC time with millisecond precision encoded in uid.
func (uid Uid) Timestamp() time.Time {
	return ulid.ULID(uid).Timestamp()
}

// IsZero reports whether uid equals ZeroUid.
func (uid Uid) IsZero() bool {
	return bytes.Equal(uid[:], ZeroUid[:])
}

// GormDataType returns the GORM schema type used for raw ULID storage.
func (uid Uid) GormDataType() string {
	return "binary(16)"
}

// Value implements driver.Valuer by returning the 16-byte binary ULID
// representation.
func (uid Uid) Value() (driver.Value, error) {
	return uid[:], nil
}

// Scan implements sql.Scanner. A nil value maps to ZeroUid.
// Accepted types are []byte of length 16 or a 26-character ULID string.
func (uid *Uid) Scan(source any) error {
	if uid == nil {
		return errors.New("tutil: ULID receiver must not be nil")
	}

	if source == nil {
		*uid = ZeroUid

		return nil
	}

	switch value := source.(type) {
	case []byte:
		if len(value) != 16 {
			return fmt.Errorf("tutil: binary ULID must contain 16 bytes, got %d", len(value))
		}

		copy(uid[:], value)

		return nil
	case string:
		parsedUid, err := ParseUid(value)
		if err != nil {
			return err
		}

		*uid = parsedUid

		return nil
	default:
		return fmt.Errorf("tutil: ULID scan source must be []byte or string, got %T", source)
	}
}

// String returns the canonical 26-character Crockford Base32 representation of uid.
func (uid Uid) String() string {
	return ulid.ULID(uid).String()
}
