package morfo

import (
	"context"
	"log/slog"
	"net/http"
	"time"
)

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
	ResponseTypeCode ResponseType = "code"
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
	switch p {
	case PromptLogin:
		return "login"
	case PromptNone:
		return "none"
	default:
		return "login"
	}
}

// SubOptions is the info Morfo gives to the consumer in order to get a new sub
type SubOptions struct {
	User   UserInformation
	Client Client
}

// UserInformation is the user context used by the IdP to perform the authorization
type UserInformation struct {
	// Authenticated tells the IdP if it should allow the none prompt
	Authenticated bool
	// AuthTime tells the IdP when the user-logged in
	AuthTime *time.Time
	// UserID is a unique identifier for the authenticated user
	UserID string
}

// Handler is the generic interface the consumers implement to handle different
// kind of non-spec responses
type Handler[T any] interface {
	Handle(w http.ResponseWriter, r *http.Request, val T)
}

// Handlers defines different handlers required by Morfo
type Handlers struct {
	// Error handles a non-spec error
	Error Handler[LocalError]
	// Authorize redirects to the authorize/consnet screen
	Authorize Handler[AuthorizeScreenHandlerParams]
}

// Provider is the generic interface the consumers implement to provider
// data to the IdP on each request
type Provider[T any] interface {
	Provide(r *http.Request) (T, error)
}

// Providers provides the IdP with different request-based utilities
type Providers struct {
	// User provider gives the IdP info about the user-context state
	User Provider[UserInformation]
}

// Helper is a helper that the IdP invokes when it needs "help" from the consumer
type Helper[I any, O any] interface {
	Help(I) (O, error)
}

// Helpers provides the IdP with non-request related helpers
type Helpers struct {
	Sub Helper[SubOptions, string]
}

// Cache provides the IdP with a cache-store
// Could be Redis, a go map or whatever
type Cache interface {
	Store(key string, value any, ttl time.Duration) error
	Load(key string) (any, error)
	Delete(key string) error
}

// Storage is the persistent storage used by the IdP
type Storage interface {
	GetConsent(ctx context.Context, clientID, userID string) (ConsentEntry, error)
	UpsertContext(ctx context.Context, clientID, userID, scope string) error
	DeleteSession(ctx context.Context, sub string) error
}

// Options configure Morfo
type Options struct {
	// Issuer is the IdP issuer URL, must be HTTPS
	Issuer string
	// Logger is a slog logger
	Logger *slog.Logger

	// Clients are the allowed Morfo clients
	Clients []Client

	// Scopes are the scopes Morfo should allow, empty allows all
	Scopes []Scope
	// ResponseTypes are the response types Morfo should allow, empty allows all
	ResponseTypes []ResponseType
	// GrantTypes are the response types Morfo should allow, empty allows all
	GrantTypes []GrantType
	// Prompts are the supported prompts
	Prompts []Prompt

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
