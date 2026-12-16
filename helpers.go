package morfo

import (
	"encoding/json/v2"
	"net/http"
	"strings"
)

func dedup[T ~string](raw string, sep string, val func(p T) bool) []T {
	mp := make(map[T]bool)

	for v := range strings.SplitSeq(raw, sep) {
		p := T(strings.TrimSpace(v))
		if !val(p) {
			continue
		}
		mp[p] = true
	}

	ar := make([]T, 0, len(mp))

	for v := range mp {
		ar = append(ar, v)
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

func toStringArr[T ~string](arr []T) []string {
	result := make([]string, len(arr))

	for i, v := range arr {
		result[i] = string(v)
	}

	return result
}
