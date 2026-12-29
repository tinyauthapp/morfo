package morfo

import (
	"net/http"
	"slices"
)

type consentStatusResponse struct {
	SkipConsent bool `json:"skip_consent"`
}

func (morfo *Morfo) ConsentStatusHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	if !useAllowedMethods(r, w, http.MethodGet) {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}

	user, err := morfo.providers.User(r)

	if err != nil {
		renderJSON(w, http.StatusOK, consentStatusResponse{false})
		return
	}

	if !user.Authenticated {
		renderJSON(w, http.StatusOK, consentStatusResponse{false})
		return
	}

	ticket := r.URL.Query().Get("morfo_ticket")

	if ticket == "" {
		renderJSON(w, http.StatusOK, consentStatusResponse{false})
		return
	}

	req, err := readAuthorizeTicket(ticket, morfo.cache.Load)

	if err != nil || req == nil {
		renderJSON(w, http.StatusOK, consentStatusResponse{false})
		return
	}

	if req.Prompt == PromptLogin.String() {
		renderJSON(w, http.StatusOK, consentStatusResponse{false})
		return
	}

	client, ok := morfo.clients[req.ClientID]

	if !ok {
		renderJSON(w, http.StatusOK, consentStatusResponse{false})
		return
	}

	if client.SkipConsent {
		renderJSON(w, http.StatusOK, consentStatusResponse{true})
		return
	}

	consent, err := morfo.getConsentEntry(r, client, user)

	if err != nil {
		renderJSON(w, http.StatusOK, consentStatusResponse{false})
		return
	}

	changed := scopeChanged(consent.Scope, dedup[Scope](req.Scope, " ", func(p Scope) bool {
		return true
	}))

	if changed {
		renderJSON(w, http.StatusOK, consentStatusResponse{false})
		return
	}

	renderJSON(w, http.StatusOK, consentStatusResponse{true})
	return
}

func scopeChanged(granted, requested []Scope) bool {
	for _, scope := range requested {
		if !slices.Contains(granted, scope) {
			return true
		}
	}

	return false
}
