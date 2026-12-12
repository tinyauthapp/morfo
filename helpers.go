package morfo

import (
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
