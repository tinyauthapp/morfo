package morfo

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
)

func (morfo *Morfo) UserInfoHandler(w http.ResponseWriter, r *http.Request) {
	if !useAllowedMethods(r, w, http.MethodGet, http.MethodPost) {
		userinfoError(w, userinfoErrorResponse{
			Error:       ErrorInvalidRequest.Error(),
			Description: "Method not allowed",
			Status:      http.StatusMethodNotAllowed,
		})
		return
	}

	header := getHeaderAccessToken(r)
	form := getFormAccessToken(r)

	if header != "" && form != "" {
		userinfoError(w, userinfoErrorResponse{
			Error:       ErrorInvalidRequest.Error(),
			Description: "Multiple access token sources",
			Status:      http.StatusBadRequest,
		})
		return
	}

	token := header

	if token == "" {
		token = form
	}

	if token == "" {
		userinfoError(w, userinfoErrorResponse{
			Status: http.StatusUnauthorized,
		})
		return
	}

	entry, err := morfo.getSessionByAccessToken(r, token)

	if err != nil {
		if errors.Is(err, StorageErrorNotFound) {
			userinfoError(w, userinfoErrorResponse{
				Error:       ErrorInvalidToken.Error(),
				Description: "Invalid or expired access token",
				Status:      http.StatusUnauthorized,
			})
			return
		}

		morfo.log.Error("Failed to get session", "error", err)
		userinfoError(w, userinfoErrorResponse{
			Error:       ErrorServerError.Error(),
			Description: "Failed to get session",
			Status:      http.StatusInternalServerError,
		})
		return
	}

	if !slices.Contains(entry.Scope, ScopeOpenID) {
		userinfoError(w, userinfoErrorResponse{
			Error:       ErrorInsufficientScope.Error(),
			Description: "Insufficient Scope",
			Status:      http.StatusForbidden,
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

func getFormAccessToken(r *http.Request) string {
	if r.Method != http.MethodPost {
		return ""
	}

	err := r.ParseForm()
	if err != nil {
		return ""
	}

	accessToken := r.PostForm.Get("access_token")
	if accessToken == "" {
		return ""
	}

	return accessToken
}

func getHeaderAccessToken(r *http.Request) string {
	authHeader := r.Header.Get("Authorization")
	typ, bearer, ok := strings.Cut(authHeader, " ")

	if !ok {
		return ""
	}

	if !strings.EqualFold(typ, "bearer") {
		return ""
	}

	return strings.TrimLeft(bearer, " ")
}
