package morfo

import (
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func basicAuthHeader(username string, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
}

func TestParseFormEncodedBasicAuth(t *testing.T) {
	testCases := []struct {
		description  string
		username     string
		password     string
		wantUsername string
		wantPassword string
		wantOk       bool
	}{
		{
			description:  "unencoded credentials pass through unchanged",
			username:     "some-client-id",
			password:     "some-client-secret",
			wantUsername: "some-client-id",
			wantPassword: "some-client-secret",
			wantOk:       true,
		},
		{
			description:  "form-encoded username and password are decoded",
			username:     url.QueryEscape("client@id"),
			password:     url.QueryEscape("p@:ss/w rd"),
			wantUsername: "client@id",
			wantPassword: "p@:ss/w rd",
			wantOk:       true,
		},
		{
			description:  "form-encoded reserved characters in the secret are decoded",
			username:     "client",
			password:     url.QueryEscape("a+b=c%&d"),
			wantUsername: "client",
			wantPassword: "a+b=c%&d",
			wantOk:       true,
		},
		{
			description:  "unencoded secret with a literal plus is not corrupted",
			username:     "client",
			password:     "abc+def",
			wantUsername: "client",
			wantPassword: "abc+def",
			wantOk:       true,
		},
		{
			description:  "unencoded secret with a malformed percent escape is not corrupted",
			username:     "client",
			password:     "pa%zz",
			wantUsername: "client",
			wantPassword: "pa%zz",
			wantOk:       true,
		},
		{
			description:  "unencoded username with a trailing percent is not corrupted",
			username:     "user%",
			password:     "pass",
			wantUsername: "user%",
			wantPassword: "pass",
			wantOk:       true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/token", nil)
			req.Header.Set("Authorization", basicAuthHeader(tc.username, tc.password))

			username, password, ok := parseFormEncodedBasicAuth(req)

			if ok != tc.wantOk {
				t.Errorf("expected ok to be %v, got %v", tc.wantOk, ok)
			}
			if username != tc.wantUsername {
				t.Errorf("expected username %q, got %q", tc.wantUsername, username)
			}
			if password != tc.wantPassword {
				t.Errorf("expected password %q, got %q", tc.wantPassword, password)
			}
		})
	}

	// Headers that are not valid basic auth at all
	req := httptest.NewRequest(http.MethodPost, "/token", nil)
	req.Header.Set("Authorization", "Bearer some-token")

	if _, _, ok := parseFormEncodedBasicAuth(req); ok {
		t.Error("expected a bearer header to not parse as basic auth")
	}

	req.Header.Set("Authorization", "Basic !!!")

	if _, _, ok := parseFormEncodedBasicAuth(req); ok {
		t.Error("expected an invalid base64 header to not parse as basic auth")
	}
}

type tokenHandlerStorageStub struct{}

func (tokenHandlerStorageStub) GetConsent(context.Context, DatabaseGetConsentEntryParams) (DatabaseConsentEntry, error) {
	return DatabaseConsentEntry{}, StorageErrorNotFound
}

func (tokenHandlerStorageStub) UpsertConsent(context.Context, DatabaseUpsertConsentEntryParams) error {
	return nil
}

func (tokenHandlerStorageStub) DeleteSession(context.Context, string) error {
	return nil
}

func (tokenHandlerStorageStub) CreateSession(_ context.Context, entry DatabaseSessionEntry) (DatabaseSessionEntry, error) {
	return entry, nil
}

func (tokenHandlerStorageStub) UpdateSession(context.Context, DatabaseUpdateSessionEntryParams) error {
	return nil
}

func (tokenHandlerStorageStub) GetSessionByRefreshToken(context.Context, string) (DatabaseSessionEntry, error) {
	return DatabaseSessionEntry{}, StorageErrorNotFound
}

func (tokenHandlerStorageStub) GetSessionByAccessToken(context.Context, string) (DatabaseSessionEntry, error) {
	return DatabaseSessionEntry{}, StorageErrorNotFound
}

func TestTokenHandlerClientAuthentication(t *testing.T) {
	// A client whose id and secret contain characters that a spec-compliant
	// client must form-encode before building the basic auth header.
	client := Client{
		ClientID:     "encoded@client",
		ClientSecret: "p@:ss/w+rd%=",
		Name:         "Encoded Client",
	}

	morfo := &Morfo{
		log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		clients:    map[string]Client{client.ClientID: client},
		grantTypes: []GrantType{GrantTypeRefreshToken},
		storage:    tokenHandlerStorageStub{},
	}

	// Client authentication passing means the request gets past the client
	// check and fails later on the unknown refresh token (400), while a
	// failed authentication is a 401.
	testCases := []struct {
		description string
		form        url.Values
		authHeader  string
		wantStatus  int
	}{
		{
			description: "form-encoded basic credentials are accepted",
			form:        url.Values{},
			authHeader:  basicAuthHeader(url.QueryEscape(client.ClientID), url.QueryEscape(client.ClientSecret)),
			wantStatus:  http.StatusBadRequest,
		},
		{
			description: "unencoded basic credentials are accepted",
			form:        url.Values{},
			authHeader:  basicAuthHeader(client.ClientID, client.ClientSecret),
			wantStatus:  http.StatusBadRequest,
		},
		{
			description: "wrong secret is rejected",
			form:        url.Values{},
			authHeader:  basicAuthHeader(client.ClientID, "wrong-secret"),
			wantStatus:  http.StatusUnauthorized,
		},
		{
			description: "form client id is kept and only the missing secret is filled from basic auth",
			form:        url.Values{"client_id": {client.ClientID}},
			authHeader:  basicAuthHeader("unknown-client", url.QueryEscape(client.ClientSecret)),
			wantStatus:  http.StatusBadRequest,
		},
		{
			description: "form client secret is kept and only the missing id is filled from basic auth",
			form:        url.Values{"client_secret": {client.ClientSecret}},
			authHeader:  basicAuthHeader(client.ClientID, "wrong-secret"),
			wantStatus:  http.StatusBadRequest,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			form := url.Values{}
			for key, values := range tc.form {
				form[key] = values
			}
			form.Set("grant_type", "refresh_token")
			form.Set("refresh_token", "unknown-refresh-token")

			req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Authorization", tc.authHeader)

			recorder := httptest.NewRecorder()
			morfo.TokenHandler(recorder, req)

			if recorder.Code != tc.wantStatus {
				t.Errorf("expected status %d, got %d with body %s", tc.wantStatus, recorder.Code, recorder.Body.String())
			}
		})
	}
}
