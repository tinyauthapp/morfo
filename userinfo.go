package morfo

import (
	"slices"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type UserInfoAddressClaims struct {
	Formatted     string `json:"formatted,omitempty"`
	StreetAddress string `json:"street_address,omitempty"`
	Locality      string `json:"locality,omitempty"`
	Region        string `json:"region,omitempty"`
	PostalCode    string `json:"postal_code,omitempty"`
	Country       string `json:"country,omitempty"`
}

type UserInfoClaims struct {
	Name                string                `json:"name,omitempty"`
	GivenName           string                `json:"given_name,omitempty"`
	FamilyName          string                `json:"family_name,omitempty"`
	MiddleName          string                `json:"middle_name,omitempty"`
	Nickname            string                `json:"nickname,omitempty"`
	PreferredUsername   string                `json:"preferred_username,omitempty"`
	Profile             string                `json:"profile,omitempty"`
	Picture             string                `json:"picture,omitempty"`
	Website             string                `json:"website,omitempty"`
	Email               string                `json:"email,omitempty"`
	EmailVerified       bool                  `json:"email_verified,omitzero"`
	Gender              string                `json:"gender,omitempty"`
	Birthdate           string                `json:"birthdate,omitempty"`
	ZoneInfo            string                `json:"zoneinfo,omitempty"`
	Locale              string                `json:"locale,omitempty"`
	PhoneNumber         string                `json:"phone_number,omitempty"`
	PhoneNumberVerified bool                  `json:"phone_number_verified,omitzero"`
	Address             UserInfoAddressClaims `json:"address,omitzero"`
	Groups              jwt.ClaimStrings      `json:"groups,omitempty"`
}

type userInfoResponse struct {
	UserInfoClaims
	Subject   string `json:"sub"`
	UpdatedAt int64  `json:"updated_at,omitzero"`
}

func (u userInfoResponse) ToClaims() UserInfoClaims {
	return u.UserInfoClaims
}

type scopedUserInfoResponseParams struct {
	claims    UserInfoClaims
	scope     []Scope
	sub       string
	updatedAt time.Time
}

func scopedUserinfoResponse(params scopedUserInfoResponseParams) userInfoResponse {
	if slices.Equal(params.scope, []Scope{ScopeOpenID}) {
		return userInfoResponse{
			Subject: params.sub,
		}
	}

	userinfo := userInfoResponse{
		Subject:   params.sub,
		UpdatedAt: params.updatedAt.Unix(),
	}

	if slices.Contains(params.scope, ScopeProfile) {
		userinfo.Name = params.claims.Name
		userinfo.PreferredUsername = params.claims.PreferredUsername
		userinfo.GivenName = params.claims.GivenName
		userinfo.FamilyName = params.claims.FamilyName
		userinfo.MiddleName = params.claims.MiddleName
		userinfo.Nickname = params.claims.Nickname
		userinfo.Profile = params.claims.Profile
		userinfo.Picture = params.claims.Picture
		userinfo.Website = params.claims.Website
		userinfo.Gender = params.claims.Gender
		userinfo.Birthdate = params.claims.Birthdate
		userinfo.ZoneInfo = params.claims.ZoneInfo
		userinfo.Locale = params.claims.Locale
	}

	if slices.Contains(params.scope, ScopeEmail) {
		userinfo.Email = params.claims.Email
		userinfo.EmailVerified = params.claims.EmailVerified
	}

	if slices.Contains(params.scope, ScopeGroups) {
		userinfo.Groups = params.claims.Groups
	}

	if slices.Contains(params.scope, ScopePhone) {
		userinfo.PhoneNumber = params.claims.PhoneNumber
		userinfo.PhoneNumberVerified = params.claims.PhoneNumberVerified
	}

	if slices.Contains(params.scope, ScopeAddress) {
		userinfo.Address = params.claims.Address
	}

	return userinfo
}
