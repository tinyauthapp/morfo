package morfo

import (
	"crypto/rand"
	cryptoHash256 "crypto/sha256"
	"encoding/base64"
	"encoding/hex"
)

func cryptoRandString(length int) string {
	src := make([]byte, length)
	rand.Read(src)
	return base64.RawURLEncoding.EncodeToString(src)[:length]
}

func sha256(token string) string {
	hasher := cryptoHash256.New()
	hasher.Write([]byte(token))
	return hex.EncodeToString(hasher.Sum(nil))
}
