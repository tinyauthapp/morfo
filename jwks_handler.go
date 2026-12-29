package morfo

import (
	"net/http"

	"github.com/go-jose/go-jose/v4"
)

func (morfo *Morfo) JWKSHandler(w http.ResponseWriter, r *http.Request) {
	if !useAllowedMethods(r, w, http.MethodGet) {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}

	jwk := createJWK(morfo.publicKey)

	renderJSON(w, http.StatusOK, jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{jwk},
	})
}
