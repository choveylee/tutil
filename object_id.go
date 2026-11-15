package tutil

import (
	"bytes"
	"database/sql/driver"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// Oid is a 12-byte MongoDB BSON ObjectID value.
// It corresponds to bson.ObjectID from the MongoDB Go driver.
type Oid [12]byte

// ZeroOid is the all-zero ObjectID used as a sentinel value.
// SQL NULL values scan as ZeroOid.
var ZeroOid = Oid(bson.NilObjectID)

// NewOidHex returns a newly generated ObjectID as a 24-character lowercase
// hexadecimal string, using the same encoding as bson.ObjectID.Hex.
func NewOidHex() string {
	return bson.NewObjectID().Hex()
}

// NewOidStr returns a newly generated ObjectID as a string using the same encoding as NewOidHex.
func NewOidStr() string {
	return Oid(bson.NewObjectID()).String()
}

// NewOid returns a newly generated ObjectID from the standard MongoDB ObjectID construction.
func NewOid() Oid {
	return Oid(bson.NewObjectID())
}

// NewOidFromTimestamp returns an ObjectID derived from timestamp using MongoDB layout:
// four big-endian seconds since the Unix epoch followed by random bytes.
func NewOidFromTimestamp(timestamp time.Time) Oid {
	return Oid(bson.NewObjectIDFromTimestamp(timestamp))
}

// NewOidHexFromTimestamp returns the hexadecimal representation of the ObjectID
// produced by NewOidFromTimestamp.
func NewOidHexFromTimestamp(timestamp time.Time) string {
	return NewOidFromTimestamp(timestamp).Hex()
}

// ParseOid parses id, which must contain exactly 24 hexadecimal digits, into an Oid.
// On failure it returns ZeroOid and a non-nil error.
func ParseOid(id string) (Oid, error) {
	if len(id) != 24 {
		return ZeroOid, fmt.Errorf("tutil: ObjectID must contain 24 hexadecimal digits, got %d", len(id))
	}

	oidBytes, err := hex.DecodeString(id)
	if err != nil {
		return ZeroOid, fmt.Errorf("tutil: decode ObjectID hexadecimal: %w", err)
	}

	var oid Oid
	copy(oid[:], oidBytes)

	return oid, nil
}

// ToOid parses id using ParseOid and returns ZeroOid if parsing fails.
func ToOid(id string) Oid {
	oid, _ := ParseOid(id)

	return oid
}

// Timestamp returns the UTC time with second precision encoded in the first four bytes of oid.
func (oid Oid) Timestamp() time.Time {
	unixSecs := binary.BigEndian.Uint32(oid[0:4])

	return time.Unix(int64(unixSecs), 0).UTC()
}

// IsZero reports whether oid equals ZeroOid.
func (oid Oid) IsZero() bool {
	return bytes.Equal(oid[:], ZeroOid[:])
}

// GormDataType returns the GORM schema type used for raw ObjectID storage.
func (oid Oid) GormDataType() string {
	return "binary(12)"
}

// Value implements driver.Valuer by returning the 12-byte binary ObjectID
// representation.
func (oid Oid) Value() (driver.Value, error) {
	return oid[:], nil
}

// Scan implements sql.Scanner. A nil value maps to ZeroOid.
// Accepted types are []byte of length 12 or a 24-digit hexadecimal string.
func (oid *Oid) Scan(source any) error {
	if oid == nil {
		return errors.New("tutil: ObjectID receiver must not be nil")
	}

	if source == nil {
		*oid = ZeroOid

		return nil
	}

	switch value := source.(type) {
	case []byte:
		if len(value) != 12 {
			return fmt.Errorf("tutil: binary ObjectID must contain 12 bytes, got %d", len(value))
		}

		copy(oid[:], value)

		return nil
	case string:
		parsedOid, err := ParseOid(value)
		if err != nil {
			return err
		}

		*oid = parsedOid

		return nil
	default:
		return fmt.Errorf("tutil: ObjectID scan source must be []byte or string, got %T", source)
	}
}

// Hex returns the canonical 24-character lowercase hexadecimal representation of oid.
func (oid Oid) Hex() string {
	return hex.EncodeToString(oid[:])
}

// String returns the same value as Hex.
func (oid Oid) String() string {
	return oid.Hex()
}
