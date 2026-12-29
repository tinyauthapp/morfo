package morfo

import (
	"fmt"
	"net/http"
	"net/url"
)

// OIDCError is an RP error defined in the OpenID Connect specification
type OIDCError string

const (
	ErrorInvalidRequest          OIDCError = "invalid_request"
	ErrorInvalidRequestURI       OIDCError = "invalid_request_uri"
	ErrorInvalidScope            OIDCError = "invalid_scope"
	ErrorUnsupportedResponseType OIDCError = "unsupported_response_type"
	ErrorLoginRequired           OIDCError = "login_required"
	ErrorServerError             OIDCError = "server_error"
	ErrorAccessDenied            OIDCError = "access_denied"
	ErrorUnsupportedGrantType    OIDCError = "unsupported_grant_type"
	ErrorInvalidClient           OIDCError = "invalid_client"
	ErrorInvalidGrant            OIDCError = "invalid_grant"
	ErrorInvalidToken            OIDCError = "invalid_token"
	ErrorInsufficientScope       OIDCError = "insufficient_scope"
)

func (e OIDCError) Error() string {
	return string(e)
}

type LocalError struct {
	// Description is a user-friendly description of what went wrong
	Description string
	// Status is the status-code the request failed with
	Status int
}

type authorizeErrorCallbackParams struct {
	url         string
	err         error
	description string
	state       string
	fragment    bool
}

type authorizeErrorParams struct {
	err      error
	message  string
	public   *LocalError
	callback *authorizeErrorCallbackParams
}

func (morfo *Morfo) authorizeError(w http.ResponseWriter, r *http.Request, params authorizeErrorParams) {
	morfo.log.Error(params.message, "err", params.err)

	if params.callback != nil {
		u, err := url.Parse(params.callback.url)

		if err != nil {
			morfo.log.Error("Failed to parse callback URL", "err", err)
			http.Error(w, "Failed to parse callback URL", http.StatusInternalServerError)
			return
		}

		q := u.Query()

		q.Set("error", params.callback.err.Error())

		if params.callback.description != "" {
			q.Set("error_description", params.callback.description)
		}

		if params.callback.state != "" {
			q.Set("state", params.callback.state)
		}

		if params.callback.fragment {
			u.Fragment = q.Encode()
		} else {
			u.RawQuery = q.Encode()
		}

		http.Redirect(w, r, u.String(), http.StatusFound)
		return
	}

	if params.public == nil {
		morfo.log.Debug("No public error was given, failing with 500")
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	morfo.handlers.Error(w, r, *params.public)
	return
}

type userinfoErrorResponse struct {
	Error       string `json:"error,omitempty"`
	Description string `json:"error_description,omitempty"`
	Status      int    `json:"-"`
}

func userinfoError(w http.ResponseWriter, res userinfoErrorResponse) {
	hint := "Bearer"

	if res.Error == "" {
		hint = fmt.Sprintf("%s realm=\"userinfo\"", hint)
	} else {
		hint = fmt.Sprintf("%s error=\"%s\"", hint, res.Error)
		if res.Description != "" {
			hint = fmt.Sprintf("%s, error_description=\"%s\"", hint, res.Description)
		}
	}

	w.Header().Set("WWW-Authenticate", hint)
	renderJSON(w, res.Status, res)
}
