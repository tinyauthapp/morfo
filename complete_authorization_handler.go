package morfo

import (
	"errors"
	"net/http"
	"net/url"
)

func (morfo *Morfo) CompleteAuthorizationHandler(w http.ResponseWriter, r *http.Request) {
	user, err := morfo.providers.User.Provide(r)
	if err != nil {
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

	err = r.ParseForm()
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

	ticket := r.Form.Get("morfo_ticket")

	req, err := morfo.getAuthorizeRequest(ticket)
	if err != nil || req == nil {
		morfo.authorizeError(w, r, authorizeErrorParams{
			err:     err,
			message: "Failed to get ticket",
			public: &LocalError{
				Description: "Could not find ticket",
				Status:      http.StatusBadRequest,
			},
		})
		return
	}

	err = morfo.deleteAuthorizeTicket(ticket)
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

	sub, err := morfo.helpers.Sub.Help(SubOptions{
		User:   user,
		Client: client,
	})
	if err != nil {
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

	err = morfo.deleteSession(r, sub)
	if err != nil {
		morfo.authorizeError(w, r, authorizeErrorParams{
			err:     err,
			message: "Failed to delete old session",
			callback: &authorizeErrorCallbackParams{
				url:         req.RedirectURI,
				err:         ErrorServerError,
				description: "Could not create session",
				state:       req.State,
			},
		})
		return
	}

	code, err := morfo.createCode(*req, user, sub)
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

	err = morfo.upsertContext(r, client, user, *req)
	if err != nil {
		morfo.log.Warn("Could not upsert context", "error", err)
	}

	q := u.Query()
	q.Set("code", code)
	q.Set("state", req.State)
	u.RawQuery = q.Encode()

	http.Redirect(w, r, u.String(), http.StatusFound)
}
