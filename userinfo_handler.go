package morfo

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
)

type userinfoErrorResponse struct {
	Error string `json:"error"`
}

func (morfo *Morfo) UserInfoHandler(w http.ResponseWriter, r *http.Request) {
	var token string

	switch r.Method {
	case http.MethodGet:
		authHeader := r.Header.Get("Authorization")
		typ, bearer, ok := strings.Cut(authHeader, " ")

		if !ok {
			renderJSON(w, http.StatusBadRequest, userinfoErrorResponse{
				Error: ErrorInvalidRequest.Error(),
			})
			return
		}

		if strings.ToLower(typ) != "bearer" {
			renderJSON(w, http.StatusBadRequest, userinfoErrorResponse{
				Error: ErrorInvalidRequest.Error(),
			})
			return
		}

		token = bearer
	case http.MethodPost:
		contentType := r.Header.Get("Content-Type")
		if contentType != "application/x-www-form-urlencoded" {
			renderJSON(w, http.StatusBadRequest, userinfoErrorResponse{
				Error: ErrorInvalidRequest.Error(),
			})
			return
		}

		err := r.ParseForm()
		if err != nil {
			morfo.log.Debug("Failed to parse form", "error", err)
			renderJSON(w, http.StatusBadRequest, userinfoErrorResponse{
				Error: ErrorInvalidRequest.Error(),
			})
			return
		}

		accessToken := r.FormValue("access_token")
		if accessToken == "" {
			renderJSON(w, http.StatusBadRequest, userinfoErrorResponse{
				Error: ErrorInvalidRequest.Error(),
			})
			return
		}

		token = accessToken
	}

	if token == "" {
		renderJSON(w, http.StatusBadRequest, userinfoErrorResponse{
			Error: ErrorInvalidRequest.Error(),
		})
		return
	}

	entry, err := morfo.getSessionByAccessToken(r, token)

	if err != nil {
		if errors.Is(err, ErrorInvalidGrant) {
			renderJSON(w, http.StatusBadRequest, userinfoErrorResponse{
				Error: ErrorInvalidGrant.Error(),
			})
			return
		}

		morfo.log.Error("Failed to get session", "error", err)
		renderJSON(w, http.StatusInternalServerError, userinfoErrorResponse{
			Error: ErrorServerError.Error(),
		})
		return
	}

	if !slices.Contains(entry.Scope, ScopeOpenID) {
		renderJSON(w, http.StatusBadRequest, userinfoErrorResponse{
			Error: ErrorInvalidScope.Error(),
		})
		return
	}

	scoped := scopedUserinfoResponse(scopedUserInfoResponseParams{
		claims:    entry.UserInfo.ToClaims(),
		scope:     entry.Scope,
		sub:       entry.Subject,
		updatedAt: time.Unix(entry.UserInfo.UpdatedAt, 0),
	})

	renderJSON(w, http.StatusOK, scoped)
}
