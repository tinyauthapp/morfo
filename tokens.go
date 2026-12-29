package morfo

import (
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

type TokenType string

const (
	TokenBearer TokenType = "Bearer"
)

func (t TokenType) String() string {
	return string(t)
}

type idTokenClaims struct {
	jwt.RegisteredClaims
	UserInfoClaims
	AuthTime        *jwt.NumericDate `json:"auth_time,omitempty"`
	Nonce           string           `json:"nonce,omitempty"`
	SessionID       string           `json:"sid,omitempty"`
	AccessTokenHash string           `json:"at_hash,omitempty"`
}

type createIDTokenParams struct {
	client      Client
	authTime    *time.Time
	nonce       string
	sub         string
	createdAt   time.Time
	sessionID   string
	userInfo    *UserInfoClaims
	accessToken string
}

func (morfo *Morfo) createIDToken(params createIDTokenParams) (string, error) {
	expiresAt := params.createdAt.Add(morfo.tokenExpiry)

	der := x509.MarshalPKCS1PublicKey(morfo.publicKey)
	if der == nil {
		return "", errors.New("failed to marshal public key")
	}

	iss := morfo.getIssuer()

	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.RS256,
		Key:       morfo.privateKey,
	}, &jose.SignerOptions{
		ExtraHeaders: map[jose.HeaderKey]any{
			"typ": "jwt",
			"jku": morfo.issuer.JoinPath(morfo.discovery.JWKSPath).String(),
			"kid": sha256(string(der)),
		},
	})

	if err != nil {
		return "", fmt.Errorf("failed to create signer: %w", err)
	}

	claims := idTokenClaims{
		Subject:   params.sub,
		Issuer:    iss,
		Audience:  jwt.ClaimStrings{params.client.ClientID},
		IssuedAt:  jwt.NewNumericDate(params.createdAt),
		ExpiresAt: jwt.NewNumericDate(expiresAt),
		Nonce:     params.nonce,
		SessionID: params.sessionID,
	}

	if params.userInfo != nil {
		claims.UserInfoClaims = *params.userInfo
	}

	if params.authTime != nil {
		claims.AuthTime = jwt.NewNumericDate(*params.authTime)
	}

	if params.accessToken != "" {
		claims.AccessTokenHash = hybridTokenHash(params.accessToken)
	}

	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("failed to marshal claims: %w", err)
	}

	object, err := signer.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("failed to sign claims: %w", err)
	}

	token, err := object.CompactSerialize()
	if err != nil {
		return "", fmt.Errorf("failed to serialize claims: %w", err)
	}

	return token, nil
}

type logoutHintClaims struct{ *idTokenClaims }

// GetExpirationTime overwrites the default expiration verifier to one
// that skips it. This is useful when parsing end-session ID tokens
// which may be expired
func (logoutHintClaims) GetExpirationTime() (*jwt.NumericDate, error) {
	return nil, nil
}

func (morfo *Morfo) decodeIDToken(token string, withExpiration bool) (*idTokenClaims, error) {
	var claims idTokenClaims
	var parserClaims jwt.Claims = &claims

	opts := []jwt.ParserOption{
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer(morfo.getIssuer()),
	}

	if withExpiration {
		opts = append(opts, jwt.WithExpirationRequired())
	} else {
		parserClaims = &logoutHintClaims{&claims}
	}

	parser := jwt.NewParser(opts...)

	t, err := parser.ParseWithClaims(token, parserClaims, func(token *jwt.Token) (any, error) {
		return morfo.publicKey, nil
	})

	if err != nil {
		return nil, fmt.Errorf("failed to parse id token: %w", err)
	}

	if !t.Valid {
		return nil, fmt.Errorf("invalid id token")
	}

	return &claims, nil
}
