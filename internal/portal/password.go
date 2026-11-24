package portal

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"strings"

	"golang.org/x/crypto/argon2"
)

const passwordPrefix = "$argon2id$v=19$m=65536,t=2,p=1$"

func derivePassword(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 2, 64*1024, 1, 32)
}

func hashPassword(password string) string {
	var salt [16]byte
	rand.Read(salt[:])
	encoding := base64.RawStdEncoding
	return passwordPrefix + encoding.EncodeToString(salt[:]) + "$" + encoding.EncodeToString(derivePassword(password, salt[:]))
}

func verifyPassword(password, encoded string) bool {
	encoded, ok := strings.CutPrefix(encoded, passwordPrefix)
	if !ok {
		return false
	}
	saltText, hashText, ok := strings.Cut(encoded, "$")
	if !ok {
		return false
	}
	salt, saltErr := base64.RawStdEncoding.DecodeString(saltText)
	hash, hashErr := base64.RawStdEncoding.DecodeString(hashText)
	if saltErr != nil || hashErr != nil || len(salt) != 16 || len(hash) != 32 {
		return false
	}
	return subtle.ConstantTimeCompare(hash, derivePassword(password, salt)) == 1
}
