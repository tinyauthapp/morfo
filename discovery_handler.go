package morfo

import (
	"net/http"
	"slices"
)

type openIDConnectConfiguration struct {
	Issuer                                   string   `json:"issuer"`
	AuthorizationEndpoint                    string   `json:"authorization_endpoint"`
	TokenEndpoint                            string   `json:"token_endpoint"`
	UserinfoEndpoint                         string   `json:"userinfo_endpoint"`
	EndSessionEndpoint                       string   `json:"end_session_endpoint"`
	JWKSURI                                  string   `json:"jwks_uri"`
	ScopesSupported                          []string `json:"scopes_supported"`
	ResponseTypesSupported                   []string `json:"response_types_supported"`
	GrantTypesSupported                      []string `json:"grant_types_supported"`
	SubjectTypesSupported                    []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported         []string `json:"id_token_signing_alg_values_supported"`
	UserinfoSignedResponseAlgValuesSupported []string `json:"userinfo_signed_response_alg_values_supported"`
	TokenEndpointAuthMethodsSupported        []string `json:"token_endpoint_auth_methods_supported"`
	ClaimsSupported                          []string `json:"claims_supported"`
	RequestParameterSupported                bool     `json:"request_parameter_supported"`
	RequestObjectSigningAlgValuesSupported   []string `json:"request_object_signing_alg_values_supported"`
	ServiceDocumentation                     string   `json:"service_documentation"`
}

func (morfo *Morfo) DiscoveryHandler(w http.ResponseWriter, r *http.Request) {
	if !useAllowedMethods(r, w, http.MethodGet) {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}

	issuer := morfo.getIssuer()

	responseTypes := make([]string, 0)

	if slices.Contains(morfo.responseTypes, ResponseTypeCode) {
		responseTypes = append(responseTypes, "code")
	}

	if slices.Contains(morfo.responseTypes, ResponseTypeIDToken) {
		responseTypes = append(responseTypes, "id_token")
		if slices.Contains(morfo.responseTypes, ResponseTypeToken) {
			responseTypes = append(responseTypes, "id_token token")
		}
	}

	renderJSON(w, http.StatusOK, openIDConnectConfiguration{
		Issuer:                                   issuer,
		AuthorizationEndpoint:                    morfo.issuer.JoinPath(morfo.discovery.AuthorizationPath).String(),
		TokenEndpoint:                            morfo.issuer.JoinPath(morfo.discovery.TokenPath).String(),
		UserinfoEndpoint:                         morfo.issuer.JoinPath(morfo.discovery.UserInfoPath).String(),
		JWKSURI:                                  morfo.issuer.JoinPath(morfo.discovery.JWKSPath).String(),
		EndSessionEndpoint:                       morfo.issuer.JoinPath(morfo.discovery.EndSessionPath).String(),
		ScopesSupported:                          toStringArr(morfo.scopes),
		ResponseTypesSupported:                   responseTypes,
		GrantTypesSupported:                      toStringArr(morfo.grantTypes),
		SubjectTypesSupported:                    toStringArr(morfo.subjectTypes),
		IDTokenSigningAlgValuesSupported:         []string{"RS256"},
		UserinfoSignedResponseAlgValuesSupported: []string{"none"},
		TokenEndpointAuthMethodsSupported:        []string{"client_secret_basic", "client_secret_post"},
		ClaimsSupported:                          supportedClaims(morfo.scopes),
		RequestParameterSupported:                true,
		RequestObjectSigningAlgValuesSupported:   []string{"none"},
		ServiceDocumentation:                     morfo.discovery.ServiceDocumentation,
	})
}

func supportedClaims(scopes []Scope) []string {
	claims := []string{"sub"}

	if len(scopes) > 1 {
		claims = append(claims, "updated_at")
	}

	profile := slices.Contains(scopes, ScopeProfile)

	if profile {
		claims = append(claims,
			"name", "given_name", "family_name", "middle_name", "nickname",
			"preferred_username", "profile", "picture", "website", "gender",
			"birthdate", "zoneinfo", "locale",
		)
	}

	if slices.Contains(scopes, ScopeEmail) {
		claims = append(claims, "email", "email_verified")
	}

	if slices.Contains(scopes, ScopePhone) {
		claims = append(claims, "phone_number", "phone_number_verified")
	}

	if slices.Contains(scopes, ScopeAddress) {
		claims = append(claims, "address")
	}

	if slices.Contains(scopes, ScopeGroups) {
		claims = append(claims, "groups")
	}

	return claims
}
