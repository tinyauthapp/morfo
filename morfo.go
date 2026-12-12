package morfo

import (
	"errors"
	"fmt"
	"log/slog"
	"net/url"
)

func (o *Options) validate() error {
	// Validate issuer URL
	if o.Issuer == "" {
		return errors.New("issuer is required")
	}

	u, err := url.Parse(o.Issuer)

	if err != nil {
		return fmt.Errorf("issuer is invalid: %w", err)
	}

	if u.Host == "" {
		return errors.New("issuer host is required")
	}

	if u.Scheme != "https" {
		return errors.New("issuer must use https")
	}

	// Validate logger
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}

	// Validate clients
	for i, client := range o.Clients {
		err = client.validate()
		if err != nil {
			return fmt.Errorf("client %d: %w", i, err)
		}
		if client.TrustedRedirectURIs == nil {
			o.Logger.Warn(fmt.Sprintf("Client with ID %s has no trusted redirect URIs", client.ClientID))
		}
	}

	// Validate scopes
	if len(o.Scopes) == 0 {
		o.Scopes = append(o.Scopes, ScopeOpenID, ScopeProfile, ScopeEmail, ScopePhone, ScopeAddress, ScopeGroups)
	}

	// Validate response types
	if len(o.ResponseTypes) == 0 {
		o.ResponseTypes = append(o.ResponseTypes, ResponseTypeCode)
	}

	// Validate grant types
	if len(o.GrantTypes) == 0 {
		o.GrantTypes = append(o.GrantTypes, GrantTypeAuthorizationCode, GrantTypeRefreshToken)
	}

	// Validate prompts
	if len(o.Prompts) == 0 {
		o.Prompts = append(o.Prompts, PromptLogin, PromptNone)
	}

	// Ensure we have required providers
	if o.Providers.User == nil {
		return errors.New("user provider is required")
	}

	// Ensure we have a cache store
	if o.Cache == nil {
		return errors.New("cache is required")
	}

	// Ensure we have required handlers
	if o.Handlers.Error == nil {
		return errors.New("handlers is required")
	}

	if o.Handlers.Authorize == nil {
		return errors.New("handlers is required")
	}

	// Ensure we have storage
	if o.Storage == nil {
		return errors.New("storage is required")
	}

	// Ensure we have the required helpers
	if o.Helpers.Sub == nil {
		return errors.New("sub helper is required")
	}

	return nil
}

// Morfo holds the IdP state
type Morfo struct {
	issuer *url.URL
	log    *slog.Logger

	clients map[string]Client

	scopes        []Scope
	responseTypes []ResponseType
	grantTypes    []GrantType
	prompts       []Prompt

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

	return &Morfo{
		log:    opts.Logger,
		issuer: u,

		clients: createClientsMap(opts.Clients),

		scopes:        opts.Scopes,
		responseTypes: opts.ResponseTypes,
		grantTypes:    opts.GrantTypes,
		prompts:       opts.Prompts,

		handlers:  opts.Handlers,
		providers: opts.Providers,
		helpers:   opts.Helpers,

		cache:   opts.Cache,
		storage: opts.Storage,
	}, nil
}
