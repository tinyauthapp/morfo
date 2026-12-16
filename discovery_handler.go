package morfo

import (
	"net/http"
)

type openIDConnectConfiguration struct {
	Issuer                                 string   `json:"issuer"`
	AuthorizationEndpoint                  string   `json:"authorization_endpoint"`
	TokenEndpoint                          string   `json:"token_endpoint"`
	UserinfoEndpoint                       string   `json:"userinfo_endpoint"`
	EndSessionEndpoint                     string   `json:"end_session_endpoint"`
	JWKSURI                                string   `json:"jwks_uri"`
	ScopesSupported                        []string `json:"scopes_supported"`
	ResponseTypesSupported                 []string `json:"response_types_supported"`
	GrantTypesSupported                    []string `json:"grant_types_supported"`
	SubjectTypesSupported                  []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported       []string `json:"id_token_signing_alg_values_supported"`
	TokenEndpointAuthMethodsSupported      []string `json:"token_endpoint_auth_methods_supported"`
	ClaimsSupported                        []string `json:"claims_supported"`
	RequestParameterSupported              bool     `json:"request_parameter_supported"`
	RequestObjectSigningAlgValuesSupported []string `json:"request_object_signing_alg_values_supported"`
}

func (morfo *Morfo) DiscoveryHandler(w http.ResponseWriter, _ *http.Request) {
	issuer := morfo.getIssuer()
	renderJSON(w, http.StatusOK, openIDConnectConfiguration{
		Issuer:                                 issuer,
		AuthorizationEndpoint:                  morfo.issuer.JoinPath("authorize").String(),
		TokenEndpoint:                          morfo.issuer.JoinPath("api/oidc/token").String(),
		UserinfoEndpoint:                       morfo.issuer.JoinPath("api/oidc/userinfo").String(),
		JWKSURI:                                morfo.issuer.JoinPath(".well-known/jwks.json").String(),
		EndSessionEndpoint:                     morfo.issuer.JoinPath("api/oidc/end-session").String(),
		ScopesSupported:                        toStringArr(morfo.scopes),
		ResponseTypesSupported:                 toStringArr(morfo.responseTypes),
		GrantTypesSupported:                    toStringArr(morfo.grantTypes),
		SubjectTypesSupported:                  []string{"pairwise"},
		IDTokenSigningAlgValuesSupported:       []string{"RS256"},
		TokenEndpointAuthMethodsSupported:      []string{"client_secret_basic", "client_secret_post"},
		ClaimsSupported:                        []string{"sub", "updated_at", "name", "preferred_username", "email", "email_verified", "groups", "phone_number", "phone_number_verified", "address", "given_name", "family_name", "middle_name", "nickname", "profile", "picture", "website", "gender", "birthdate", "zoneinfo", "locale"},
		RequestParameterSupported:              true,
		RequestObjectSigningAlgValuesSupported: []string{"none"},
	})
}
