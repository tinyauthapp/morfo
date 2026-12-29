package morfo

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"
	"uuid"
)

func (morfo *Morfo) CompleteAuthorizationHandler(w http.ResponseWriter, r *http.Request) {
	if !useAllowedMethods(r, w, http.MethodPost) {
		morfo.authorizeError(w, r, authorizeErrorParams{
			err:     errors.New("unsupported method"),
			message: fmt.Sprintf("unsupported method: %s", r.Method),
			public: &LocalError{
				Description: "Method not allowed",
				Status:      http.StatusMethodNotAllowed,
			},
		})
		return
	}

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

	if err := morfo.validateAuthorizeParams(*req); err != nil {
		morfo.authorizeError(w, r, authorizeErrorParams{
			err:     err,
			message: "Invalid authorization ticket",
			public: &LocalError{
				Description: "The authorization request is no longer valid.",
				Status:      http.StatusBadRequest,
			},
		})
		return
	}

	rtps := morfo.parseResponseType(req.ResponseType)
	scope := morfo.parseScope(req.Scope)
	isImplicit := slices.Contains(rtps, ResponseTypeIDToken)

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
				fragment:    isImplicit,
			},
		})
		return
	}

	sid := uuid.New().String()

	q := make(url.Values)
	if !isImplicit {
		q = u.Query()
		q.Del("state")
	}

	switch {
	case isImplicit:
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

		needsAccessToken := slices.Contains(rtps, ResponseTypeToken)

		if !needsAccessToken || morfo.userInfoInIDToken {
			params.userInfo = &claims
		}

		if needsAccessToken {
			params.accessToken = cryptoRandString(32)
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

		if needsAccessToken {
			accessTokenExpiry := t.Add(morfo.tokenExpiry)

			err = morfo.createSession(r, session{
				SessionID:         sid,
				Subject:           sub,
				AccessTokenExpiry: accessTokenExpiry,
				AccessTokenHash:   sha256(params.accessToken),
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

			q.Set("access_token", params.accessToken)
			q.Set("token_type", TokenBearer.String())
			q.Set("expires_in", strconv.FormatInt(int64(morfo.tokenExpiry/time.Second), 10))
		}
	default:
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

	if isImplicit {
		encoded := q.Encode()
		decoded, err := url.PathUnescape(encoded)
		if err != nil {
			morfo.authorizeError(w, r, authorizeErrorParams{
				err:     err,
				message: "Failed to finalize request",
				callback: &authorizeErrorCallbackParams{
					url:         req.RedirectURI,
					err:         ErrorServerError,
					description: "Could not finalize request",
					state:       req.State,
					fragment:    true,
				},
			})
			return
		}

		u.Fragment = decoded
		u.RawFragment = encoded
	} else {
		u.RawQuery = q.Encode()
	}

	err = morfo.upsertContext(r, client, user, *req)
	if err != nil {
		morfo.log.Warn("Could not upsert context", "error", err)
	}

	http.Redirect(w, r, u.String(), http.StatusFound)
}
