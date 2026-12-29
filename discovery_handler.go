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
	ServiceDocumentation                   string   `json:"service_documentation"`
}

func (morfo *Morfo) DiscoveryHandler(w http.ResponseWriter, r *http.Request) {
	if !useAllowedMethods(r, w, http.MethodGet) {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}

	issuer := morfo.getIssuer()
	renderJSON(w, http.StatusOK, openIDConnectConfiguration{
		Issuer:                                 issuer,
		AuthorizationEndpoint:                  morfo.issuer.JoinPath(morfo.discovery.AuthorizationPath).String(),
		TokenEndpoint:                          morfo.issuer.JoinPath(morfo.discovery.TokenPath).String(),
		UserinfoEndpoint:                       morfo.issuer.JoinPath(morfo.discovery.UserInfoPath).String(),
		JWKSURI:                                morfo.issuer.JoinPath(morfo.discovery.JWKSPath).String(),
		EndSessionEndpoint:                     morfo.issuer.JoinPath(morfo.discovery.EndSessionPath).String(),
		ScopesSupported:                        toStringArr(morfo.scopes),
		ResponseTypesSupported:                 toStringArr(morfo.responseTypes),
		GrantTypesSupported:                    toStringArr(morfo.grantTypes),
		SubjectTypesSupported:                  toStringArr(morfo.subjectTypes),
		IDTokenSigningAlgValuesSupported:       []string{"RS256"},
		TokenEndpointAuthMethodsSupported:      []string{"client_secret_basic", "client_secret_post"},
		ClaimsSupported:                        []string{"sub", "updated_at", "name", "preferred_username", "email", "email_verified", "groups", "phone_number", "phone_number_verified", "address", "given_name", "family_name", "middle_name", "nickname", "profile", "picture", "website", "gender", "birthdate", "zoneinfo", "locale"},
		RequestParameterSupported:              true,
		RequestObjectSigningAlgValuesSupported: []string{"none"},
		ServiceDocumentation:                   morfo.discovery.ServiceDocumentation,
	})
}
