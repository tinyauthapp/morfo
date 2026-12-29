package morfo

import (
	"net/http"

	"github.com/go-jose/go-jose/v4"
)

type jwksError struct {
	Message string `json:"message"`
}

func (morfo *Morfo) JWKSHandler(w http.ResponseWriter, r *http.Request) {
	if !useAllowedMethods(r, w, http.MethodGet) {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}

	jwk, err := createJWK(morfo.publicKey)
	if err != nil {
		morfo.log.Error("Error creating JWK", "error", err)
		renderJSON(w, http.StatusInternalServerError, jwksError{
			Message: "Error creating JWK",
		})
		return
	}

	renderJSON(w, http.StatusOK, jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{jwk},
	})
}
