package morfo

import (
	"encoding/json/v2"
	"net/http"
	"net/url"
	"strings"
)

func dedup[T ~string](raw string, sep string, val func(p T) bool) []T {
	mp := make(map[T]bool)
	var ar []T

	for v := range strings.SplitSeq(raw, sep) {
		p := T(strings.TrimSpace(v))
		if p == "" || mp[p] || !val(p) {
			continue
		}
		mp[p] = true
		ar = append(ar, p)
	}

	return ar
}

func renderJSON(w http.ResponseWriter, status int, value any) {
	bytes, err := json.Marshal(value)

	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(bytes)
}

// parseFormEncodedBasicAuth reads the basic authorization header of a
// request whose username and password were encoded with the
// application/x-www-form-urlencoded encoding before the header was built,
// as required for OAuth 2.0 client authentication by RFC 6749 section 2.3.1.
func parseFormEncodedBasicAuth(r *http.Request) (username, password string, ok bool) {
	username, password, ok = r.BasicAuth()

	if !ok {
		return "", "", false
	}

	return decodeFormEncodedCredential(username), decodeFormEncodedCredential(password), true
}

func decodeFormEncodedCredential(credential string) string {
	// A credential without any escape was not form-encoded, so return it
	// as-is. Decoding it anyway would corrupt values such as a secret with
	// a literal +, which unescaping would turn into a space.
	if !strings.Contains(credential, "%") {
		return credential
	}

	decoded, err := url.QueryUnescape(credential)

	// A malformed escape means the credential was most likely sent
	// unencoded with a literal % in it, so keep the original value
	// instead of failing or mangling the authentication attempt.
	if err != nil {
		return credential
	}

	return decoded
}

func toStringArr[T ~string](arr []T) []string {
	result := make([]string, len(arr))

	for i, v := range arr {
		result[i] = string(v)
	}

	return result
}
