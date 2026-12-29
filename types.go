package morfo

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"time"
)

type CacheError string

const (
	CacheErrorNotFound CacheError = "not_found"
)

func (e CacheError) Error() string {
	return string(e)
}

type StorageError string

const (
	StorageErrorNotFound StorageError = "not_found"
)

func (e StorageError) Error() string {
	return string(e)
}

type Scope string

const (
	ScopeOpenID  Scope = "openid"
	ScopeProfile Scope = "profile"
	ScopeEmail   Scope = "email"
	ScopePhone   Scope = "phone"
	ScopeAddress Scope = "address"
	ScopeGroups  Scope = "groups"
)

func (s Scope) String() string {
	return string(s)
}

type ResponseType string

const (
	ResponseTypeCode    ResponseType = "code"
	ResponseTypeToken   ResponseType = "token"
	ResponseTypeIDToken ResponseType = "id_token"
)

func (r ResponseType) String() string {
	return string(r)
}

type GrantType string

const (
	GrantTypeAuthorizationCode GrantType = "authorization_code"
	GrantTypeRefreshToken      GrantType = "refresh_token"
)

func (r GrantType) String() string {
	return string(r)
}

type Prompt string

const (
	PromptLogin Prompt = "login"
	PromptNone  Prompt = "none"
)

func (p Prompt) String() string {
	return string(p)
}

type SubjectType string

const (
	SubjectPairwise SubjectType = "pairwise"
)

func (s SubjectType) String() string {
	return string(s)
}

// SubOptions is the info Morfo gives to the consumer in order to get a new sub
type SubOptions struct {
	Request *http.Request
	User    UserInformation
	Client  Client
}

// LogoutOptions lets the host identify the local session and clear its cookie before redirect.
type LogoutOptions struct {
	Request        *http.Request
	ResponseWriter http.ResponseWriter
}

// UserInformation is the user context used by the IdP to perform the authorization
type UserInformation struct {
	// Authenticated tells the IdP if it should allow the none prompt
	Authenticated bool `json:"authenticated"`
	// AuthTime tells the IdP when the user-logged in
	AuthTime *time.Time `json:"auth_time,omitempty"`
	// UserID is a unique identifier for the authenticated user
	UserID string `json:"user_id"`
	// Claims are all of the user information used in the OIDC responses, they can be empty
	Claims UserInfoClaims `json:"claims"`
}

// Handler is the type that consumers implement to have different kinds
// of non-spec responses
type Handler[T any] func(w http.ResponseWriter, r *http.Request, params T)

// Handlers defines different handlers required by Morfo
type Handlers struct {
	// Error handles a non-spec error
	Error Handler[LocalError]
	// Authorize redirects to the authorize/consnet screen
	Authorize Handler[AuthorizeScreenHandlerParams]
	// Logout screen redirect to the logout screen
	Logout Handler[LogoutScreenParams]
}

// Provider is the type the consumers implement to provider
// data to the IdP on each request
type Provider[T any] func(r *http.Request) (T, error)

// Providers provides the IdP with different request-based utilities
type Providers struct {
	// User provider gives the IdP info about the user-context state
	User Provider[UserInformation]
}

// Helper is a helper that the IdP invokes when it needs "help" from the consumer
type Helper[I any, O any] func(I) (O, error)

// Helpers provides the IdP with non-request related helpers
type Helpers struct {
	Sub    Helper[SubOptions, string]
	Logout Helper[LogoutOptions, bool]
}

// Cache provides the IdP with a cache-store
// Reads must observe completed writes across all instances sharing the cache.
type Cache interface {
	Store(key string, bytes []byte, ttl time.Duration) error
	Load(key string) ([]byte, error)
	// Consume atomically retrieves and removes the value, returning CacheErrorNotFound on a miss.
	Consume(key string) ([]byte, error)
	Delete(key string) error
}

// Storage is the persistent storage used by the IdP
type Storage interface {
	GetConsent(ctx context.Context, params DatabaseGetConsentEntryParams) (DatabaseConsentEntry, error)
	UpsertConsent(ctx context.Context, params DatabaseUpsertConsentEntryParams) error
	// DeleteSession is idempotent: the session may already be absent.
	DeleteSession(ctx context.Context, sid string) error
	CreateSession(ctx context.Context, session DatabaseSessionEntry) (DatabaseSessionEntry, error)
	UpdateSession(ctx context.Context, params DatabaseUpdateSessionEntryParams) error
	GetSessionByRefreshToken(ctx context.Context, refreshToken string) (DatabaseSessionEntry, error)
	GetSessionByAccessToken(ctx context.Context, accessToken string) (DatabaseSessionEntry, error)
}

// Discovery defines metadata about the discovery endpoint
// of Morfo such as the API paths
type Discovery struct {
	// AuthorizationPath is the path the RP calls to begin the authorization
	AuthorizationPath string
	// TokenPath is used to obtain the ID and access tokens
	TokenPath string
	// UserInfoPath gives the user claims
	UserInfoPath string
	// JWKSPath provides the IdP's public key in the JWK format
	JWKSPath string
	// EndSessionPath is the path the RP calls to end the session
	EndSessionPath string
	// ServiceDocumentation is a URL to the OP's documentation site
	ServiceDocumentation string
}

// Options configure Morfo
type Options struct {
	// Issuer is the IdP issuer URL, must be HTTPS
	Issuer string
	// Logger is a slog logger
	Logger *slog.Logger
	// PrivateKey is the private key for the IdP
	PrivateKey CryptoKey
	// PublicKey is the public key for the IdP
	PublicKey CryptoKey
	// TokenExpiry defines the expiry for the ID and access tokens
	TokenExpiry time.Duration
	// UserInfoInIDToken includes the user-info in the ID token which is not
	// spec-compliant but some apps use it
	UserInfoInIDToken bool

	// Clients are the allowed Morfo clients
	Clients []Client

	// Scopes are the scopes Morfo should allow, empty allows all
	Scopes []Scope
	// ResponseTypes are the response types Morfo should allow, empty allows all
	ResponseTypes []ResponseType
	// GrantTypes are the grant types Morfo should allow, empty allows all
	GrantTypes []GrantType
	// Prompts are the supported prompts
	Prompts []Prompt
	// SubjectTypes is how the OP generates the subs (see section 8.1 of the OpenID Connect spec)
	SubjectTypes []SubjectType

	// Discovery
	Discovery Discovery

	// Handlers handle custom non-spec responses
	Handlers Handlers
	// Providers provide data on each request to the IdP
	Providers Providers
	// Helpers helps the IdP with different things
	Helpers Helpers

	// Cache provides the IdP with a cache
	Cache Cache

	// Storage provides the IdP with persistent storage
	Storage Storage
}

// CryptoKey is just a struct that either points to text key
// or to a path in order to read or generate one
type CryptoKey struct {
	Path    string
	Content []byte
}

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

	if u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("issuer must not contain credentials, a query, or a fragment")
	}

	if o.TokenExpiry < time.Second {
		return errors.New("token expiry must be at least one second")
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

	if !slices.Contains(o.Scopes, ScopeOpenID) {
		return errors.New("openid scope is required for morfo")
	}

	// Validate response types
	if len(o.ResponseTypes) == 0 {
		o.ResponseTypes = append(o.ResponseTypes, ResponseTypeCode, ResponseTypeIDToken, ResponseTypeToken)
	}

	if slices.Contains(o.ResponseTypes, ResponseTypeToken) && !slices.Contains(o.ResponseTypes, ResponseTypeIDToken) {
		return errors.New("id_token response type is required for token response type")
	}

	// Validate grant types
	if len(o.GrantTypes) == 0 {
		o.GrantTypes = append(o.GrantTypes, GrantTypeAuthorizationCode, GrantTypeRefreshToken)
	}

	// Validate prompts
	if len(o.Prompts) == 0 {
		o.Prompts = append(o.Prompts, PromptLogin, PromptNone)
	}

	// Validate subject types
	if len(o.SubjectTypes) == 0 {
		o.SubjectTypes = append(o.SubjectTypes, SubjectPairwise)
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
		return errors.New("error handler is required")
	}

	if o.Handlers.Authorize == nil {
		return errors.New("authorize handler is required")
	}

	if o.Handlers.Logout == nil {
		return errors.New("logout handler is required")
	}

	// Ensure we have storage
	if o.Storage == nil {
		return errors.New("storage is required")
	}

	// Ensure we have the required helpers
	if o.Helpers.Sub == nil {
		return errors.New("sub helper is required")
	}

	// Validate the discovery stuff
	if o.Discovery.JWKSPath == "" {
		o.Discovery.JWKSPath = "/.well-known/jwks.json"
	}

	if o.Discovery.ServiceDocumentation == "" {
		o.Discovery.ServiceDocumentation = "https://github.com/tinyauthapp/morfo"
	}

	if o.Discovery.EndSessionPath == "" {
		o.Discovery.EndSessionPath = "/end-session"
	}

	if o.Discovery.UserInfoPath == "" {
		o.Discovery.UserInfoPath = "/userinfo"
	}

	if o.Discovery.TokenPath == "" {
		o.Discovery.TokenPath = "/token"
	}

	if o.Discovery.AuthorizationPath == "" {
		o.Discovery.AuthorizationPath = "/authorize"
	}

	return nil
}
