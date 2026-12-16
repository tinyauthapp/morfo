package morfo

import (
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

	req, err := getTokenRequest(r)
	if err != nil {
		renderJSON(w, http.StatusUnauthorized, tokenErrorResponse{ErrorInvalidRequest.Error()})
		return
	}

	if !slices.Contains(morfo.grantTypes, GrantType(req.GrantType)) {
		renderJSON(w, http.StatusUnauthorized, tokenErrorResponse{ErrorUnsupportedGrantType.Error()})
		return
	}

	clientId := req.ClientID
	clientSecret := req.ClientSecret

	if clientId == "" || clientSecret == "" {
		i, s, ok := r.BasicAuth()
		if !ok {
			r.Header.Set("WWW-Authenticate", `Basic realm="Morfo Token Endpoint"`)
			renderJSON(w, http.StatusUnauthorized, tokenErrorResponse{ErrorInvalidClient.Error()})
			return
		}
		clientId = i
		clientSecret = s
	}

	client, ok := morfo.clients[clientId]
	if !ok {
		renderJSON(w, http.StatusUnauthorized, tokenErrorResponse{ErrorInvalidClient.Error()})
		return
	}

	if subtle.ConstantTimeCompare([]byte(sha256(client.ClientSecret)), []byte(sha256(clientSecret))) == 1 {
		renderJSON(w, http.StatusUnauthorized, tokenErrorResponse{ErrorInvalidClient.Error()})
		return
	}

	switch GrantType(req.GrantType) {
	case GrantTypeAuthorizationCode:
		codeHash := sha256(req.Code)
		entry, err := morfo.getCode(codeHash)

		if err != nil || entry == nil {
			reuse, err := morfo.getUsedCode(codeHash)

			if reuse != nil {
				err = morfo.deleteSession(r, reuse.Sub)
				if err != nil {
					morfo.log.Error("Failed to delete session after code reuse", "error", err)
				}
			} else if !errors.Is(err, CacheErrorNotFound) {
				morfo.log.Error("Failed to get used code entries from cache", "error", err)
			}

			renderJSON(w, http.StatusUnauthorized, tokenErrorResponse{ErrorInvalidClient.Error()})
			return
		}

		err = morfo.markCodeUsed(codeHash, entry.Subject)
		if err != nil {
			morfo.log.Warn("Failed to mark code used", "error", err)
		}

		ok := validatePKCE(entry.CodeChallenge, req.CodeVerifier)
		if !ok {
			renderJSON(w, http.StatusUnauthorized, tokenErrorResponse{ErrorInvalidGrant.Error()})
			return
		}

		t := time.Now()

		idToken, err := morfo.createIDToken(createIDTokenParams{
			client:    client,
			authTime:  entry.Userinfo.AuthTime,
			nonce:     entry.Nonce,
			sub:       entry.Subject,
			claims:    entry.Userinfo.Claims,
			createdAt: t,
		})

		if err != nil {
			morfo.log.Error("Failed to create id token", "error", err)
			renderJSON(w, http.StatusInternalServerError, tokenErrorResponse{ErrorServerError.Error()})
			return
		}

		accessToken := cryptoRandString(32)
		refreshToken := cryptoRandString(32)

		accessTokenExpiry := t.Add(morfo.tokenExpiry)
		refreshTokenExpiry := t.Add(2 * morfo.tokenExpiry)

		scopedUserInfo := scopedUserinfoResponse(scopedUserInfoResponseParams{
			claims:    entry.Userinfo.Claims,
			scope:     entry.Scope,
			sub:       entry.Subject,
			updatedAt: t,
		})

		err = morfo.createSession(r, Session{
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

		scope := make([]string, len(entry.Scope))

		for _, s := range entry.Scope {
			scope = append(scope, s.String())
		}

		renderJSON(w, http.StatusOK, tokenResponse{
			AccessToken:  accessToken,
			RefreshToken: refreshToken,
			TokenType:    TokenBearer.String(),
			ExpiresIn:    int64(morfo.tokenExpiry),
			IDToken:      idToken,
			Scope:        strings.Join(scope, " "),
		})
		return
	case GrantTypeRefreshToken:
		entry, err := morfo.getSessionByRefreshToken(r, req.RefreshToken, req.ClientID)
		if err != nil {
			if errors.Is(err, ErrorInvalidGrant) {
				renderJSON(w, http.StatusUnauthorized, tokenErrorResponse{ErrorInvalidGrant.Error()})
				return
			}

			if errors.Is(err, ErrorInvalidClient) {
				renderJSON(w, http.StatusUnauthorized, tokenErrorResponse{ErrorInvalidClient.Error()})
				return
			}

			morfo.log.Error("Failed to get session by refresh token", "error", err)
			renderJSON(w, http.StatusInternalServerError, tokenErrorResponse{ErrorServerError.Error()})
			return
		}

		t := time.Now()

		idToken, err := morfo.createIDToken(createIDTokenParams{
			client:    client,
			nonce:     entry.Nonce,
			sub:       entry.Subject,
			claims:    entry.UserInfo.ToClaims(),
			createdAt: t,
		})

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
			renderJSON(w, http.StatusUnauthorized, tokenErrorResponse{ErrorServerError.Error()})
			return
		}

		scope := make([]string, len(entry.Scope))

		for _, s := range entry.Scope {
			scope = append(scope, s.String())
		}

		renderJSON(w, http.StatusOK, tokenResponse{
			AccessToken:  accessToken,
			RefreshToken: refreshToken,
			TokenType:    TokenBearer.String(),
			ExpiresIn:    int64(morfo.tokenExpiry),
			IDToken:      idToken,
			Scope:        strings.Join(scope, " "),
		})
		return
	}

	renderJSON(w, http.StatusUnauthorized, tokenErrorResponse{ErrorInvalidClient.Error()})
}

func getTokenRequest(r *http.Request) (tokenRequest, error) {
	err := r.ParseForm()
	if err != nil {
		return tokenRequest{}, fmt.Errorf("could not parse form: %w", err)
	}

	return tokenRequest{
		GrantType:    r.Form.Get("grant_type"),
		Code:         r.Form.Get("code"),
		RedirectURI:  r.Form.Get("redirect_uri"),
		RefreshToken: r.Form.Get("refresh_token"),
		ClientSecret: r.Form.Get("client_secret"),
		ClientID:     r.Form.Get("client_id"),
		CodeVerifier: r.Form.Get("code_verifier"),
	}, nil
}
