package morfo

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var (
	errRequestJWTEmpty = errors.New("request jwt is empty")
)

type authorizeRequest struct {
	Scope               string `json:"scope"`
	ResponseType        string `json:"response_type"`
	ClientID            string `json:"client_id"`
	RedirectURI         string `json:"redirect_uri"`
	State               string `json:"state"`
	Nonce               string `json:"nonce"`
	CodeChallenge       string `json:"code_challenge"`
	CodeChallengeMethod string `json:"code_challenge_method"`
	Prompt              string `json:"prompt"`
	MaxAge              string `json:"max_age"`
}

type AuthorizeScreenHandlerParams struct {
	Ticket string
	Scopes []Scope
	Name   string
	Prompt Prompt
}

func (morfo *Morfo) BeginAuthorizationHandler(w http.ResponseWriter, r *http.Request) {
	if !useAllowedMethods(r, w, http.MethodPost, http.MethodGet) {
		morfo.authorizeError(w, r, authorizeErrorParams{
			err:     errors.New("invalid method"),
			message: fmt.Sprintf("invalid method: %s", r.Method),
			public: &LocalError{
				Description: "The authorization request is invalid.",
				Status:      http.StatusMethodNotAllowed,
			},
		})
		return
	}

	req, err := resolveAuthorizeRequest(r)

	if err != nil {
		morfo.authorizeError(w, r, authorizeErrorParams{
			err:     err,
			message: "Failed to resolve authorize request",
			public: &LocalError{
				Description: "The authorization request is invalid.",
				Status:      http.StatusBadRequest,
			},
		})
		return
	}

	client, ok := morfo.clients[req.ClientID]

	if !ok {
		morfo.authorizeError(w, r, authorizeErrorParams{
			err:     errors.New("client not found"),
			message: "Client not found",
			public: &LocalError{
				Description: "The requested client could not be found.",
				Status:      http.StatusBadRequest,
			},
		})
		return
	}

	granted := morfo.parseScope(req.Scope)
	rtps := morfo.parseResponseType(req.ResponseType)
	useFragment := slices.Contains(rtps, ResponseTypeIDToken)
	err = morfo.validateAuthorizeParams(req)

	if err != nil {
		if !errors.Is(err, ErrorInvalidRequestURI) {
			morfo.authorizeError(w, r, authorizeErrorParams{
				err:     err,
				message: "Invalid request parameters",
				callback: &authorizeErrorCallbackParams{
					url:         req.RedirectURI,
					err:         err,
					description: "Invalid request parameters",
					state:       req.State,
					fragment:    useFragment,
				},
			})
			return
		}
		morfo.authorizeError(w, r, authorizeErrorParams{
			err:     err,
			message: "Redirect URI not trusted",
			public: &LocalError{
				Description: "The provided redirect URI is not trusted",
				Status:      http.StatusBadRequest,
			},
		})
		return
	}

	prompts := morfo.parsePrompt(req.Prompt)

	if slices.Contains(prompts, PromptNone) && len(prompts) > 1 {
		morfo.authorizeError(w, r, authorizeErrorParams{
			err:     errors.New("prompt contains more than one prompt"),
			message: "Invalid prompt",
			callback: &authorizeErrorCallbackParams{
				url:         req.RedirectURI,
				err:         ErrorInvalidRequest,
				description: "Invalid request parameters",
				state:       req.State,
				fragment:    useFragment,
			},
		})
		return
	}

	user, err := morfo.providers.User(r)

	if err != nil {
		morfo.authorizeError(w, r, authorizeErrorParams{
			err:     err,
			message: "Failed to resolve user",
			callback: &authorizeErrorCallbackParams{
				url:         req.RedirectURI,
				err:         ErrorServerError,
				description: "Failed to resolve user",
				state:       req.State,
				fragment:    useFragment,
			},
		})
		return
	}

	if !user.Authenticated && slices.Contains(prompts, PromptNone) {
		morfo.authorizeError(w, r, authorizeErrorParams{
			err:     errors.New("user is not logged in"),
			message: "Cannot use prompt none on non-logged in user",
			callback: &authorizeErrorCallbackParams{
				url:         req.RedirectURI,
				err:         ErrorLoginRequired,
				description: "Login is required",
				state:       req.State,
				fragment:    useFragment,
			},
		})
		return
	}

	req.Scope = strings.Join(toStringArr(granted), " ")
	ticket, err := morfo.createAuthorizeTicket(req)

	if err != nil {
		morfo.authorizeError(w, r, authorizeErrorParams{
			err:     err,
			message: "Failed to create authorize ticket",
			callback: &authorizeErrorCallbackParams{
				url:         req.RedirectURI,
				err:         ErrorServerError,
				description: "Could not create a ticket to authorize you",
				state:       req.State,
				fragment:    useFragment,
			},
		})
		return
	}

	values := AuthorizeScreenHandlerParams{
		Ticket: ticket,
		Scopes: granted,
		Name:   client.Name,
	}

	if len(prompts) > 0 {
		values.Prompt = prompts[0]
	}

	if req.MaxAge != "" {
		maxAge, err := strconv.Atoi(req.MaxAge)

		if err != nil {
			morfo.authorizeError(w, r, authorizeErrorParams{
				err:     err,
				message: "Invalid max age",
				callback: &authorizeErrorCallbackParams{
					url:         req.RedirectURI,
					err:         ErrorInvalidRequest,
					description: "Invalid request parameters",
					state:       req.State,
					fragment:    useFragment,
				},
			})
			return
		}

		if user.Authenticated {
			if user.AuthTime == nil {
				morfo.authorizeError(w, r, authorizeErrorParams{
					err:     errors.New("no auth time"),
					message: "User is authenticated without auth time",
					callback: &authorizeErrorCallbackParams{
						url:         req.RedirectURI,
						err:         ErrorLoginRequired,
						description: "Could not authenticate user",
						state:       req.State,
						fragment:    useFragment,
					},
				})
				return
			}

			if user.AuthTime.Add(time.Duration(maxAge) * time.Second).Before(time.Now()) {
				values.Prompt = PromptLogin
			}
		}
	}

	morfo.handlers.Authorize(w, r, values)
}

func resolveAuthorizeRequest(r *http.Request) (authorizeRequest, error) {
	requestJWT, err := resolveAuthorizeRequestJWT(r)

	if err == nil {
		return requestJWT, nil
	}

	if !errors.Is(err, errRequestJWTEmpty) {
		return authorizeRequest{}, err
	}

	return resolveAuthorizeParams(r)
}

// TODO: support signed request JWT
func resolveAuthorizeRequestJWT(r *http.Request) (authorizeRequest, error) {
	raw := r.URL.Query().Get("request")

	if raw == "" && r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			return authorizeRequest{}, fmt.Errorf("failed to parse form: %w", err)
		}
		raw = r.PostForm.Get("request")
	}

	if raw == "" {
		return authorizeRequest{}, errRequestJWTEmpty
	}

	var claims jwt.MapClaims

	token, _, err := jwt.NewParser().ParseUnverified(raw, &claims)
	if err != nil {
		return authorizeRequest{}, fmt.Errorf("failed to parse authorize request jwt: %w", err)
	}

	alg, ok := token.Header["alg"].(string)

	if !ok || alg != "none" || string(token.Signature) != "" {
		return authorizeRequest{}, fmt.Errorf("only unsigned jwts are supported for authorize requests")
	}

	get := func(k string) string {
		v, _ := claims[k].(string)
		return v
	}

	return authorizeRequest{
		Scope:               get("scope"),
		ResponseType:        get("response_type"),
		ClientID:            get("client_id"),
		RedirectURI:         get("redirect_uri"),
		State:               get("state"),
		Nonce:               get("nonce"),
		CodeChallenge:       get("code_challenge"),
		CodeChallengeMethod: get("code_challenge_method"),
		Prompt:              get("prompt"),
		MaxAge:              get("max_age"),
	}, nil
}

func resolveAuthorizeParams(r *http.Request) (authorizeRequest, error) {
	if r.Method == http.MethodPost {
		err := r.ParseForm()
		if err != nil {
			return authorizeRequest{}, fmt.Errorf("failed to parse form: %w", err)
		}

		return authorizeRequest{
			Scope:               r.Form.Get("scope"),
			ResponseType:        r.Form.Get("response_type"),
			ClientID:            r.Form.Get("client_id"),
			RedirectURI:         r.Form.Get("redirect_uri"),
			State:               r.Form.Get("state"),
			Nonce:               r.Form.Get("nonce"),
			CodeChallenge:       r.Form.Get("code_challenge"),
			CodeChallengeMethod: r.Form.Get("code_challenge_method"),
			Prompt:              r.Form.Get("prompt"),
			MaxAge:              r.Form.Get("max_age"),
		}, nil
	}

	return authorizeRequest{
		Scope:               r.URL.Query().Get("scope"),
		ResponseType:        r.URL.Query().Get("response_type"),
		ClientID:            r.URL.Query().Get("client_id"),
		RedirectURI:         r.URL.Query().Get("redirect_uri"),
		State:               r.URL.Query().Get("state"),
		Nonce:               r.URL.Query().Get("nonce"),
		CodeChallenge:       r.URL.Query().Get("code_challenge"),
		CodeChallengeMethod: r.URL.Query().Get("code_challenge_method"),
		Prompt:              r.URL.Query().Get("prompt"),
		MaxAge:              r.URL.Query().Get("max_age"),
	}, nil
}

func (morfo *Morfo) validateAuthorizeParams(req authorizeRequest) error {
	client, ok := morfo.clients[req.ClientID]
	if !ok {
		return ErrorAccessDenied
	}

	if !slices.Contains(client.TrustedRedirectURIs, req.RedirectURI) {
		return ErrorInvalidRequestURI
	}

	scopes := strings.Split(req.Scope, " ")

	if !slices.Contains(scopes, "openid") {
		return ErrorInvalidScope
	}

	for _, scope := range scopes {
		if !slices.Contains(morfo.scopes, Scope(scope)) {
			return ErrorInvalidScope
		}
	}

	switch req.ResponseType {
	case "":
		return ErrorInvalidRequest

	case "code":
		if !slices.Contains(morfo.responseTypes, ResponseTypeCode) {
			return ErrorUnsupportedResponseType
		}
	case "id_token", "id_token token", "token id_token":
		if !slices.Contains(morfo.responseTypes, ResponseTypeIDToken) {
			return ErrorUnsupportedResponseType
		}

		if (req.ResponseType == "id_token token" ||
			req.ResponseType == "token id_token") &&
			!slices.Contains(morfo.responseTypes, ResponseTypeToken) {
			return ErrorUnsupportedResponseType
		}

		if req.Nonce == "" {
			return ErrorInvalidRequest
		}

		u, err := url.Parse(req.RedirectURI)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" {
			return ErrorInvalidRequest
		}

	default:
		return ErrorUnsupportedResponseType
	}

	// PKCE code challenge method if set
	if req.CodeChallengeMethod != "" {
		if req.CodeChallenge == "" || (req.CodeChallengeMethod != "S256" && req.CodeChallengeMethod != "plain") {
			return ErrorInvalidRequest
		}
	}

	return nil
}

func (morfo *Morfo) parsePrompt(raw string) []Prompt {
	return dedup[Prompt](raw, " ", func(p Prompt) bool {
		if !slices.Contains(morfo.prompts, p) {
			morfo.log.Warn("Requested prompt is not supported", "prompt", p)
			return false
		}
		return true
	})
}

func (morfo *Morfo) parseScope(raw string) []Scope {
	return dedup[Scope](raw, " ", func(p Scope) bool {
		if !slices.Contains(morfo.scopes, p) {
			morfo.log.Warn("Requested scope is not supported", "scope", p)
			return false
		}
		return true
	})
}

func (morfo *Morfo) parseResponseType(raw string) []ResponseType {
	return dedup[ResponseType](raw, " ", func(p ResponseType) bool {
		if !slices.Contains(morfo.responseTypes, p) {
			morfo.log.Warn("Requested response type is not supported", "type", p)
			return false
		}
		return true
	})
}
