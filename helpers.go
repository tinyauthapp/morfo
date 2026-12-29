package morfo

import (
	"encoding/json/v2"
	"net/http"
	"slices"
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

func toStringArr[T ~string](arr []T) []string {
	result := make([]string, len(arr))

	for i, v := range arr {
		result[i] = string(v)
	}

	return result
}

func useAllowedMethods(r *http.Request, w http.ResponseWriter, methods ...string) bool {
	if len(methods) == 0 {
		return true
	}

	ok := slices.Contains(methods, r.Method)

	if !ok {
		w.Header().Set("Allow", strings.Join(methods, ", "))
		return false
	}

	return true
}
