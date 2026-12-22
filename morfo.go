package morfo

import (
	"crypto/rsa"
	"fmt"
	"log/slog"
	"net/url"
	"time"
)

// Morfo holds the IdP state
type Morfo struct {
	issuer            *url.URL
	log               *slog.Logger
	publicKey         *rsa.PublicKey
	privateKey        *rsa.PrivateKey
	tokenExpiry       time.Duration
	userInfoInIDToken bool

	clients map[string]Client

	scopes        []Scope
	responseTypes []ResponseType
	grantTypes    []GrantType
	prompts       []Prompt
	subjectTypes  []SubjectType

	discovery Discovery

	handlers  Handlers
	providers Providers
	helpers   Helpers

	cache   Cache
	storage Storage
}

// New creates a new Morfo IdP
func New(opts Options) (*Morfo, error) {
	err := opts.validate()
	if err != nil {
		return nil, err
	}

	u, err := url.Parse(opts.Issuer)
	if err != nil {
		return nil, fmt.Errorf("issuer is invalid: %w", err)
	}

	private, public, err := setupKeys(opts.PrivateKey, opts.PublicKey)
	if err != nil {
		return nil, err
	}

	return &Morfo{
		log:               opts.Logger,
		issuer:            u,
		privateKey:        private,
		publicKey:         public,
		clients:           createClientsMap(opts.Clients),
		tokenExpiry:       opts.TokenExpiry,
		userInfoInIDToken: opts.UserInfoInIDToken,

		scopes:        opts.Scopes,
		responseTypes: opts.ResponseTypes,
		grantTypes:    opts.GrantTypes,
		prompts:       opts.Prompts,
		subjectTypes:  opts.SubjectTypes,

		discovery: opts.Discovery,

		handlers:  opts.Handlers,
		providers: opts.Providers,
		helpers:   opts.Helpers,

		cache:   opts.Cache,
		storage: opts.Storage,
	}, nil
}

func (morfo *Morfo) getIssuer() string {
	return morfo.issuer.String()
}
