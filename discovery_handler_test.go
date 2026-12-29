package morfo

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestDiscoveryHandlerAdvertisesUnsignedUserinfo(t *testing.T) {
	issuer, err := url.Parse("https://example.com")
	if err != nil {
		t.Fatalf("failed to parse issuer: %v", err)
	}

	morfo := &Morfo{
		issuer:        issuer,
		scopes:        []Scope{ScopeOpenID},
		responseTypes: []ResponseType{ResponseTypeCode},
		grantTypes:    []GrantType{GrantTypeAuthorizationCode, GrantTypeRefreshToken},
		subjectTypes:  []SubjectType{SubjectPairwise},
		discovery: Discovery{
			AuthorizationPath:    "/authorize",
			TokenPath:            "/token",
			UserInfoPath:         "/userinfo",
			JWKSPath:             "/jwks.json",
			EndSessionPath:       "/end-session",
			ServiceDocumentation: "https://example.com/docs",
		},
	}

	req := httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
	recorder := httptest.NewRecorder()

	morfo.DiscoveryHandler(recorder, req)

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d with body %s", recorder.Code, recorder.Body.String())
	}

	decodedBody := make(map[string]any)
	if err := json.Unmarshal(recorder.Body.Bytes(), &decodedBody); err != nil {
		t.Fatalf("failed to decode discovery document: %v", err)
	}

	// The userinfo endpoint returns plain unsigned JSON, so the discovery
	// document has to advertise "none" or clients will not know what to
	// expect from it.
	algValues, ok := decodedBody["userinfo_signed_response_alg_values_supported"].([]any)
	if !ok {
		t.Fatalf("expected userinfo_signed_response_alg_values_supported in the discovery document, got %v", decodedBody)
	}

	if len(algValues) != 1 || algValues[0] != "none" {
		t.Errorf("expected userinfo_signed_response_alg_values_supported to be [none], got %v", algValues)
	}
}
