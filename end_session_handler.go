package morfo

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
)

type LogoutReason string

// Post logout redirect URI -> PLRU

const (
	LogoutNoClient       LogoutReason = "no_client"
	LogoutPLRUNotTrusted LogoutReason = "plru_not_trusted"
	LogoutPLRUInvalid    LogoutReason = "plru_invalid"
	LogoutNoInfo         LogoutReason = "no_info"
)

func (l LogoutReason) String() string {
	return string(l)
}

type LogoutScreenParams struct {
	Reason LogoutReason
}

type endSessionRequest struct {
	IDTokenHint           string
	ClientID              string
	PostLogoutRedirectURI string
	State                 string
}

func (morfo *Morfo) EndSessionHandler(w http.ResponseWriter, r *http.Request) {
	if !useAllowedMethods(r, w, http.MethodGet, http.MethodPost) {
		morfo.handlers.Error(w, r, LocalError{
			Description: "Method not allowed",
			Status:      http.StatusMethodNotAllowed,
		})
		return
	}

	req, err := getEndSessionRequest(r)

	if err != nil {
		morfo.handlers.Error(w, r, LocalError{
			Description: "Failed to get end session request",
			Status:      http.StatusBadRequest,
		})
		return
	}

	var idToken *idTokenClaims

	if req.IDTokenHint != "" {
		claims, err := morfo.decodeIDToken(req.IDTokenHint, false)

		if err != nil {
			morfo.log.Error("Failed to decode ID token", "error", err)
			morfo.handlers.Error(w, r, LocalError{
				Description: "Invalid ID token",
				Status:      http.StatusBadRequest,
			})
			return
		}

		idToken = claims
	}

	if idToken != nil {
		aud, _ := idToken.GetAudience()
		if req.ClientID == "" && len(aud) == 1 {
			req.ClientID = aud[0]
		}

		client, known := morfo.clients[req.ClientID]
		if !known || !slices.Contains(aud, req.ClientID) {
			morfo.log.Error("Invalid client ID", "client_id", req.ClientID)
			morfo.handlers.Error(w, r, LocalError{
				Description: "Invalid client ID",
				Status:      http.StatusBadRequest,
			})
			return
		}

		user, err := morfo.providers.User(r)
		if err != nil {
			morfo.log.Error("Failed to resolve user", "error", err)
			morfo.handlers.Error(w, r, LocalError{Description: "Failed to resolve user", Status: http.StatusInternalServerError})
			return
		}

		if user.Authenticated {
			sub, err := morfo.helpers.Sub(SubOptions{
				Request: r,
				User:    user,
				Client:  client,
			})

			if err != nil {
				morfo.log.Error("Failed to help sub session", "error", err)
				morfo.handlers.Error(w, r, LocalError{
					Description: "Failed to help sub session",
					Status:      http.StatusInternalServerError,
				})
				return
			}

			if subtle.ConstantTimeCompare([]byte(idToken.Subject), []byte(sub)) != 1 {
				morfo.log.Error("Invalid subject", "subject", sub)
				morfo.handlers.Error(w, r, LocalError{
					Description: "Invalid subject",
					Status:      http.StatusBadRequest,
				})
				return
			}
		}

		err = morfo.deleteSession(r, idToken.SessionID)

		if err != nil {
			morfo.log.Error("Failed to delete session", "error", err)
			morfo.handlers.Error(w, r, LocalError{
				Description: "Failed to delete session",
				Status:      http.StatusInternalServerError,
			})
			return
		}
	}

	client, ok := morfo.clients[req.ClientID]

	if req.PostLogoutRedirectURI != "" {
		if !ok {
			morfo.handlers.Logout(w, r, LogoutScreenParams{
				Reason: LogoutNoClient,
			})
			return
		}

		if !slices.Contains(client.TrustedPostLogoutRedirectURIs, req.PostLogoutRedirectURI) {
			morfo.log.Warn("Post logout redirect URI not trusted")
			morfo.handlers.Logout(w, r, LogoutScreenParams{
				Reason: LogoutPLRUNotTrusted,
			})
			return
		}

		u, err := url.Parse(req.PostLogoutRedirectURI)

		if err != nil {
			morfo.log.Error("Failed to parse post logout redirect URI", "error", err)
			morfo.handlers.Logout(w, r, LogoutScreenParams{
				Reason: LogoutPLRUInvalid,
			})
			return
		}

		if morfo.helpers.Logout != nil {
			_, err = morfo.helpers.Logout(LogoutOptions{Request: r, ResponseWriter: w})
			if err != nil {
				morfo.log.Warn("Failed to logout non-morfo session", "error", err)
			}
		}

		if req.State != "" {
			q := u.Query()
			q.Set("state", req.State)
			u.RawQuery = q.Encode()
		}

		http.Redirect(w, r, u.String(), http.StatusFound)
		return
	}

	morfo.handlers.Logout(w, r, LogoutScreenParams{
		Reason: LogoutNoInfo,
	})
}

func getEndSessionRequest(r *http.Request) (endSessionRequest, error) {
	switch r.Method {
	case http.MethodGet:
		return endSessionRequestFromQuery(r)
	case http.MethodPost:
		return endSessionRequestFromForm(r)
	default:
		return endSessionRequest{}, errors.New("method not allowed")
	}
}

func endSessionRequestFromForm(r *http.Request) (endSessionRequest, error) {
	if r.Method != http.MethodPost {
		return endSessionRequest{}, errors.New("post method required")
	}

	err := r.ParseForm()
	if err != nil {
		return endSessionRequest{}, fmt.Errorf("failed to parse form: %w", err)
	}

	return endSessionRequest{
		IDTokenHint:           r.PostForm.Get("id_token_hint"),
		ClientID:              r.PostForm.Get("client_id"),
		PostLogoutRedirectURI: r.PostForm.Get("post_logout_redirect_uri"),
		State:                 r.PostForm.Get("state"),
	}, nil
}

func endSessionRequestFromQuery(r *http.Request) (endSessionRequest, error) {
	if r.Method != http.MethodGet {
		return endSessionRequest{}, errors.New("query method required")
	}

	q := r.URL.Query()

	return endSessionRequest{
		IDTokenHint:           q.Get("id_token_hint"),
		ClientID:              q.Get("client_id"),
		PostLogoutRedirectURI: q.Get("post_logout_redirect_uri"),
		State:                 q.Get("state"),
	}, nil
}
