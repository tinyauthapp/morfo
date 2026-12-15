package morfo

import "net/http"

type jwksError struct {
	Message string `json:"message"`
}

func (morfo *Morfo) JWKSHandler(w http.ResponseWriter, r *http.Request) {
	jwk, err := createJWK(morfo.publicKey)
	if err != nil {
		morfo.log.Error("Error creating JWK", "error", err)
		renderJSON(w, http.StatusInternalServerError, jwksError{
			Message: "Error creating JWK",
		})
		return
	}

	w.Header().Set("Content-Type", "application/json")

	_, _ = w.Write([]byte("{\"keys\":["))
	_, _ = w.Write(jwk)
	_, _ = w.Write([]byte("]}"))

	w.WriteHeader(http.StatusOK)
}
