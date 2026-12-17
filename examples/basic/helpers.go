package main

import (
	"html/template"
	"net/http"
	"time"

	"github.com/tinyauthapp/morfo"
)

// This will be the function that Morfo invokes and
// asks your frontend to display an error. The errors
// coming from the morfo.LocalError struct are already
// human friendly so, you can pass them as is.
type errorHandler struct{}

func (e errorHandler) Handle(w http.ResponseWriter, _ *http.Request, l morfo.LocalError) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(l.Status)
	_, _ = w.Write([]byte(l.Description))
}

// This is your authorize/consnet screen. In order for an IdP to follow the specification,
// you should also display the scopes as well as invoke the skip consent endpoint to skip
// the screen if the user doesn't need to authorize said application again.
type authorizeHandler struct{}

func (a authorizeHandler) Handle(w http.ResponseWriter, _ *http.Request, l morfo.AuthorizeScreenHandlerParams) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	tmpl := template.Must(template.New("redirect").Parse(`
		<form method="POST" action="authorize-complete">
			<input type="hidden" name="morfo_ticket" value="{{.}}">
			<button type="submit">Continue</button>
		</form>
	`))

	_ = tmpl.Execute(w, l.Ticket)
}

// The logout handler is called after the RP (relying-party) calls the
// end-session endpoint. It usually displays a message like "Your have been logged out"
// especially when it also logs-out the actual user-session in your app.
type logoutHandler struct{}

func (l logoutHandler) Handle(w http.ResponseWriter, _ *http.Request, _ morfo.LogoutScreenParams) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("assume we are logged out"))
}

// The user provider provides Morfo with all of the user information
// we have about the user. This information is later used to compile
// and return the user-info claims in the user-info endpoint.
type userProvider struct{}

func (u userProvider) Provide(_ *http.Request) (morfo.UserInformation, error) {
	t := time.Now()
	return morfo.UserInformation{
		Authenticated: true,
		AuthTime:      &t,
		UserID:        "some-local-user",
		Claims: morfo.UserInfoClaims{
			PreferredUsername: "some-local-user",
			Email:             "user@example.com",
			EmailVerified:     true,
		},
	}, nil
}

// This is mostly required by Tinyauth, but, Morfo doesn't generate
// subjects by itself. You can generate them however you like, just make
// sure that they never collide regardless of client since sessions are keyed
// by the subject.
type subHelper struct{}

func (s subHelper) Help(opts morfo.SubOptions) (string, error) {
	return "sub:" + opts.User.UserID, nil
}
