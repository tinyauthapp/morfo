package morfo

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

type tokenRequest struct {
	GrantType    string
	Code         string
	RedirectURI  string
	RefreshToken string
	ClientSecret string
	ClientID     string
	CodeVerifier string
}

type tokenErrorResponse struct {
	Error string `json:"error"`
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	IDToken      string `json:"id_token"`
	Scope        string `json:"scope"`
}

func (morfo *Morfo) TokenHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		renderJSON(w, http.StatusMethodNotAllowed, tokenErrorResponse{ErrorInvalidRequest.Error()})
		return
	}

	req, err := getTokenRequest(r)
	if err != nil {
		renderJSON(w, http.StatusBadRequest, tokenErrorResponse{ErrorInvalidRequest.Error()})
		return
	}

	if !slices.Contains(morfo.grantTypes, GrantType(req.GrantType)) {
		renderJSON(w, http.StatusBadRequest, tokenErrorResponse{ErrorUnsupportedGrantType.Error()})
		return
	}

	clientId := req.ClientID
	clientSecret := req.ClientSecret

	if clientId == "" || clientSecret == "" {
		i, s, ok := parseFormEncodedBasicAuth(r)
		if !ok {
			w.Header().Set("WWW-Authenticate", `Basic realm="Morfo Token Endpoint"`)
			renderJSON(w, http.StatusUnauthorized, tokenErrorResponse{ErrorInvalidClient.Error()})
			return
		}

		// Only fill in the credentials that are missing from the form, a
		// value that was sent in the form should never be silently
		// overwritten by the basic auth header.
		if clientId == "" {
			clientId = i
		}

		if clientSecret == "" {
			clientSecret = s
		}
	}

	client, ok := morfo.clients[clientId]
	if !ok || subtle.ConstantTimeCompare([]byte(sha256(client.ClientSecret)), []byte(sha256(clientSecret))) != 1 {
		w.Header().Set("WWW-Authenticate", `Basic realm="Morfo Token Endpoint"`)
		renderJSON(w, http.StatusUnauthorized, tokenErrorResponse{ErrorInvalidClient.Error()})
		return
	}

	switch GrantType(req.GrantType) {
	case GrantTypeAuthorizationCode:
		codeHash := sha256(req.Code)
		entry, err := morfo.getCode(codeHash)

		if err != nil {
			morfo.log.Error("Failed to get authorization code", "error", err)
			renderJSON(w, http.StatusInternalServerError, tokenErrorResponse{ErrorServerError.Error()})
			return
		}
		if entry == nil {
			reuse, err := morfo.getUsedCode(codeHash)

			if reuse != nil && reuse.ClientID == client.ClientID {
				if !reuse.Revoked {
					reuse.Revoked = true
					err = morfo.storeUsedCode(codeHash, *reuse)
				}
				err = errors.Join(err, morfo.deleteCodeSession(r, reuse.SessionID))
			}
			if err != nil {
				morfo.log.Error("Failed to process code reuse", "error", err)
				renderJSON(w, http.StatusInternalServerError, tokenErrorResponse{ErrorServerError.Error()})
				return
			}

			renderJSON(w, http.StatusBadRequest, tokenErrorResponse{ErrorInvalidGrant.Error()})
			return
		}

		if entry.ClientID != client.ClientID || req.RedirectURI != entry.RedirectURI || !validatePKCE(entry.CodeChallenge, req.CodeVerifier) {
			renderJSON(w, http.StatusBadRequest, tokenErrorResponse{ErrorInvalidGrant.Error()})
			return
		}

		t := time.Now().UTC()
		scopedUserInfo := scopedUserinfoResponse(scopedUserInfoResponseParams{
			claims:    entry.Userinfo.Claims,
			scope:     entry.Scope,
			sub:       entry.Subject,
			updatedAt: t,
		})

		params := createIDTokenParams{
			client:    client,
			authTime:  entry.Userinfo.AuthTime,
			nonce:     entry.Nonce,
			sub:       entry.Subject,
			createdAt: t,
			sessionID: entry.SessionID,
		}

		if morfo.userInfoInIDToken {
			claims := scopedUserInfo.ToClaims()
			params.userInfo = &claims
		}

		idToken, err := morfo.createIDToken(params)

		if err != nil {
			morfo.log.Error("Failed to create id token", "error", err)
			renderJSON(w, http.StatusInternalServerError, tokenErrorResponse{ErrorServerError.Error()})
			return
		}

		accessToken := cryptoRandString(32)
		refreshToken := cryptoRandString(32)

		accessTokenExpiry := t.Add(morfo.tokenExpiry)
		refreshTokenExpiry := t.Add(2 * morfo.tokenExpiry)

		err = morfo.createSession(r, session{
			SessionID:          entry.SessionID,
			Subject:            entry.Subject,
			AccessTokenHash:    sha256(accessToken),
			RefreshTokenHash:   sha256(refreshToken),
			AccessTokenExpiry:  accessTokenExpiry,
			RefreshTokenExpiry: refreshTokenExpiry,
			Scope:              entry.Scope,
			ClientID:           entry.ClientID,
			Nonce:              entry.Nonce,
			UserInfo:           scopedUserInfo,
		})

		if err != nil {
			morfo.log.Error("Failed to create session", "error", err)
			renderJSON(w, http.StatusInternalServerError, tokenErrorResponse{ErrorServerError.Error()})
			return
		}

		used, err := morfo.getUsedCode(codeHash)
		if err != nil || !used.activeFor(entry) {
			if err := errors.Join(err, morfo.deleteCodeSession(r, entry.SessionID)); err != nil {
				morfo.log.Error("Failed to confirm code exchange", "error", err)
				renderJSON(w, http.StatusInternalServerError, tokenErrorResponse{ErrorServerError.Error()})
				return
			}
			renderJSON(w, http.StatusBadRequest, tokenErrorResponse{ErrorInvalidGrant.Error()})
			return
		}

		renderJSON(w, http.StatusOK, tokenResponse{
			AccessToken:  accessToken,
			RefreshToken: refreshToken,
			TokenType:    TokenBearer.String(),
			ExpiresIn:    int64(morfo.tokenExpiry / time.Second),
			IDToken:      idToken,
			Scope:        strings.Join(toStringArr(entry.Scope), " "),
		})
		return
	case GrantTypeRefreshToken:
		entry, err := morfo.getSessionByRefreshToken(r, req.RefreshToken, client.ClientID)
		if err != nil {
			if errors.Is(err, ErrorInvalidGrant) || errors.Is(err, StorageErrorNotFound) {
				renderJSON(w, http.StatusBadRequest, tokenErrorResponse{ErrorInvalidGrant.Error()})
				return
			}

			morfo.log.Error("Failed to get session by refresh token", "error", err)
			renderJSON(w, http.StatusInternalServerError, tokenErrorResponse{ErrorServerError.Error()})
			return
		}

		t := time.Now().UTC()

		params := createIDTokenParams{
			client:    client,
			nonce:     entry.Nonce,
			sub:       entry.Subject,
			createdAt: t,
			sessionID: entry.SessionID,
		}

		if morfo.userInfoInIDToken {
			claims := entry.UserInfo.ToClaims()
			params.userInfo = &claims
		}

		idToken, err := morfo.createIDToken(params)

		if err != nil {
			morfo.log.Error("Failed to create id token", "error", err)
			renderJSON(w, http.StatusInternalServerError, tokenErrorResponse{ErrorServerError.Error()})
			return
		}

		accessToken := cryptoRandString(32)
		refreshToken := cryptoRandString(32)

		entry.AccessTokenHash = sha256(accessToken)
		entry.RefreshTokenHash = sha256(refreshToken)

		entry.AccessTokenExpiry = t.Add(morfo.tokenExpiry)
		entry.RefreshTokenExpiry = t.Add(2 * morfo.tokenExpiry)

		err = morfo.updateSession(r, entry)
		if err != nil {
			morfo.log.Error("Failed to update session", "error", err)
			renderJSON(w, http.StatusInternalServerError, tokenErrorResponse{ErrorServerError.Error()})
			return
		}

		renderJSON(w, http.StatusOK, tokenResponse{
			AccessToken:  accessToken,
			RefreshToken: refreshToken,
			TokenType:    TokenBearer.String(),
			ExpiresIn:    int64(morfo.tokenExpiry / time.Second),
			IDToken:      idToken,
			Scope:        strings.Join(toStringArr(entry.Scope), " "),
		})
		return
	}

	renderJSON(w, http.StatusUnauthorized, tokenErrorResponse{ErrorInvalidClient.Error()})
}

func (morfo *Morfo) deleteCodeSession(r *http.Request, sid string) error {
	// Revocation must continue even if the request has been cancelled.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	return morfo.storage.DeleteSession(ctx, sid)
}

func getTokenRequest(r *http.Request) (tokenRequest, error) {
	err := r.ParseForm()
	if err != nil {
		return tokenRequest{}, fmt.Errorf("could not parse form: %w", err)
	}

	return tokenRequest{
		GrantType:    r.PostForm.Get("grant_type"),
		Code:         r.PostForm.Get("code"),
		RedirectURI:  r.PostForm.Get("redirect_uri"),
		RefreshToken: r.PostForm.Get("refresh_token"),
		ClientSecret: r.PostForm.Get("client_secret"),
		ClientID:     r.PostForm.Get("client_id"),
		CodeVerifier: r.PostForm.Get("code_verifier"),
	}, nil
}
