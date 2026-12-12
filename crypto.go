package morfo

import (
	"crypto/rand"
	"encoding/base64"
)

func cryptoRandString(length int) string {
	src := make([]byte, length)
	rand.Read(src)
	return base64.RawURLEncoding.EncodeToString(src)[:length]
}
