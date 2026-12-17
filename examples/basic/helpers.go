package main

import (
	"html/template"
	"net/http"
	"time"

	"github.com/tinyauthapp/morfo"
)

type errorHandler struct{}

func (e errorHandler) Handle(w http.ResponseWriter, _ *http.Request, l morfo.LocalError) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(l.Status)
	_, _ = w.Write([]byte(l.Description))
}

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

type logoutHandler struct{}

func (l logoutHandler) Handle(w http.ResponseWriter, _ *http.Request, _ morfo.LogoutScreenParams) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("assume we are logged out"))
}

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

type subHelper struct{}

func (s subHelper) Help(opts morfo.SubOptions) (string, error) {
	return "sub:" + opts.User.UserID, nil
}
