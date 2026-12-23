package morfo

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"
	"uuid"
)

func (morfo *Morfo) CompleteAuthorizationHandler(w http.ResponseWriter, r *http.Request) {
	err := r.ParseForm()
	if err != nil {
		morfo.authorizeError(w, r, authorizeErrorParams{
			err:     err,
			message: "Failed to parse form",
			public: &LocalError{
				Description: "Could not parse form",
				Status:      http.StatusBadRequest,
			},
		})
		return
	}

	if err := http.NewCrossOriginProtection().Check(r); err != nil {
		morfo.handlers.Error(w, r, LocalError{Description: "Cross-origin authorization is not allowed", Status: http.StatusForbidden})
		return
	}

	user, err := morfo.providers.User(r)
	if err != nil || !user.Authenticated || user.UserID == "" {
		morfo.authorizeError(w, r, authorizeErrorParams{
			err:     err,
			message: "User not logged in",
			public: &LocalError{
				Description: "The user is not logged in",
				Status:      http.StatusUnauthorized,
			},
		})
		return
	}

	ticket := r.PostForm.Get("morfo_ticket")

	req, err := readAuthorizeTicket(ticket, morfo.cache.Consume)
	if err != nil {
		morfo.authorizeError(w, r, authorizeErrorParams{
			err:     err,
			message: "Failed to consume ticket",
			public: &LocalError{
				Description: "Could not consume ticket",
				Status:      http.StatusInternalServerError,
			},
		})
		return
	}

	if req == nil {
		morfo.authorizeError(w, r, authorizeErrorParams{
			err:     CacheErrorNotFound,
			message: "Ticket not found",
			public: &LocalError{
				Description: "Could not find ticket",
				Status:      http.StatusBadRequest,
			},
		})
		return
	}

	client, ok := morfo.clients[req.ClientID]
	if !ok {
		morfo.authorizeError(w, r, authorizeErrorParams{
			err:     errors.New("client not found"),
			message: "Could not find client",
			public: &LocalError{
				Description: "Could not find client",
				Status:      http.StatusBadRequest,
			},
		})
		return
	}

	u, err := url.Parse(req.RedirectURI)
	if err != nil {
		morfo.authorizeError(w, r, authorizeErrorParams{
			err:     err,
			message: "Could not parse redirect URI",
			public: &LocalError{
				Description: "Invalid redirect URI",
				Status:      http.StatusBadRequest,
			},
		})
		return
	}

	sub, err := morfo.helpers.Sub(SubOptions{
		Request: r,
		User:    user,
		Client:  client,
	})
	if err != nil || sub == "" {
		morfo.authorizeError(w, r, authorizeErrorParams{
			err:     err,
			message: "Could not create subject",
			callback: &authorizeErrorCallbackParams{
				url:         req.RedirectURI,
				err:         ErrorServerError,
				description: "Could not create subject",
				state:       req.State,
			},
		})
		return
	}

	rtps := morfo.parseResponseType(req.ResponseType)
	scope := morfo.parseScope(req.Scope)
	sid := uuid.New().String()
	q := u.Query()

	switch {
	case slices.Contains(rtps, ResponseTypeIDToken):
		t := time.Now().UTC()
		scopedUserInfo := scopedUserinfoResponse(scopedUserInfoResponseParams{
			claims:    user.Claims,
			scope:     scope,
			sub:       sub,
			updatedAt: t,
		})

		claims := scopedUserInfo.ToClaims()

		params := createIDTokenParams{
			client:    client,
			authTime:  user.AuthTime,
			nonce:     req.Nonce,
			sub:       sub,
			createdAt: t,
			sessionID: sid,
		}

		if !slices.Contains(rtps, ResponseTypeToken) || morfo.userInfoInIDToken {
			params.userInfo = &claims
		}

		accessToken := cryptoRandString(32)

		if slices.Contains(rtps, ResponseTypeToken) {
			params.accessToken = accessToken
		}

		idToken, err := morfo.createIDToken(params)

		if err != nil {
			morfo.authorizeError(w, r, authorizeErrorParams{
				err:     err,
				message: "Failed to create ID token",
				callback: &authorizeErrorCallbackParams{
					url:         req.RedirectURI,
					err:         ErrorServerError,
					description: "Could not create ID token",
					state:       req.State,
					fragment:    true,
				},
			})
			return
		}

		q.Set("id_token", idToken)
		q.Set("token_type", TokenBearer.String())
		q.Set("expires_in", strconv.FormatInt(int64(morfo.tokenExpiry/time.Second), 10))

		if slices.Contains(rtps, ResponseTypeToken) {
			accessTokenExpiry := t.Add(morfo.tokenExpiry)

			err = morfo.createSession(r, session{
				SessionID:         sid,
				Subject:           sub,
				AccessTokenExpiry: accessTokenExpiry,
				AccessTokenHash:   sha256(accessToken),
				Scope:             scope,
				ClientID:          req.ClientID,
				Nonce:             req.Nonce,
				UserInfo:          scopedUserInfo,
			})

			if err != nil {
				morfo.authorizeError(w, r, authorizeErrorParams{
					err:     err,
					message: "Failed to create session",
					callback: &authorizeErrorCallbackParams{
						url:         req.RedirectURI,
						err:         ErrorServerError,
						description: "Could not create session",
						state:       req.State,
						fragment:    true,
					},
				})
				return
			}

			q.Set("access_token", accessToken)
		}
	case slices.Contains(rtps, ResponseTypeCode):
		code, err := morfo.createCode(*req, user, sub, sid)
		if err != nil {
			morfo.authorizeError(w, r, authorizeErrorParams{
				err:     err,
				message: "Failed to create code",
				callback: &authorizeErrorCallbackParams{
					url:         req.RedirectURI,
					err:         ErrorServerError,
					description: "Could not create code",
					state:       req.State,
				},
			})
			return
		}

		q.Set("code", code)
	}

	if req.State != "" {
		q.Set("state", req.State)
	}

	if slices.Contains(rtps, ResponseTypeIDToken) {
		u.Fragment = q.Encode()
	} else {
		u.RawQuery = q.Encode()
	}

	err = morfo.upsertContext(r, client, user, *req)
	if err != nil {
		morfo.log.Warn("Could not upsert context", "error", err)
	}

	http.Redirect(w, r, u.String(), http.StatusFound)
}
