package morfo

import (
	"fmt"
	"net/http"
	"time"
)

type ConsentEntry struct {
	Scope     []Scope
	CreatedAt time.Time
}

type Session struct {
	Subject            string
	AccessTokenHash    string
	RefreshTokenHash   string
	AccessTokenExpiry  time.Time
	RefreshTokenExpiry time.Time
	Scope              []Scope
	ClientID           string
	Nonce              string
	UserInfo           UserInfoResponse
}

func (morfo *Morfo) getConsentEntry(r *http.Request, client Client, user UserInformation) (ConsentEntry, error) {
	entry, err := morfo.storage.GetConsent(r.Context(), client.ClientID, user.UserID)
	if err != nil {
		return ConsentEntry{}, fmt.Errorf("failed to get consent entry: %w", err)
	}
	return entry, nil
}

func (morfo *Morfo) deleteSession(r *http.Request, sub string) error {
	err := morfo.storage.DeleteSession(r.Context(), sub)
	if err != nil {
		return fmt.Errorf("failed to delete session: %w", err)
	}
	return nil
}

func (morfo *Morfo) upsertContext(r *http.Request, client Client, user UserInformation, req AuthorizeRequest) error {
	err := morfo.storage.UpsertConsent(r.Context(), client.ClientID, user.UserID, req.Scope)
	if err != nil {
		return fmt.Errorf("failed to upsert context: %w", err)
	}
	return nil
}

func (morfo *Morfo) createSession(r *http.Request, params Session) error {
	_, err := morfo.storage.CreateSession(r.Context(), params)
	if err != nil {
		return fmt.Errorf("failed to create session: %w", err)
	}
	return nil
}

func (morfo *Morfo) getSessionByRefreshToken(r *http.Request, refreshToken string, clientID string) (Session, error) {
	entry, err := morfo.storage.GetSessionByRefreshToken(r.Context(), sha256(refreshToken))
	if err != nil {
		return Session{}, fmt.Errorf("failed to get session by refresh token: %w", err)
	}

	if time.Now().After(entry.AccessTokenExpiry) {
		return Session{}, ErrorInvalidGrant
	}

	if entry.ClientID != clientID {
		return Session{}, ErrorInvalidClient
	}

	return entry, nil
}

func (morfo *Morfo) updateSession(r *http.Request, params Session) error {
	err := morfo.storage.UpdateSession(r.Context(), params)
	if err != nil {
		return fmt.Errorf("failed to update session: %w", err)
	}
	return nil
}

func (morfo *Morfo) getSessionByAccessToken(r *http.Request, accessToken string) (Session, error) {
	entry, err := morfo.storage.GetSessionByAccessToken(r.Context(), sha256(accessToken))
	if err != nil {
		return Session{}, fmt.Errorf("failed to get session by access token: %w", err)
	}

	if time.Now().After(entry.AccessTokenExpiry) {
		return Session{}, ErrorInvalidGrant
	}

	return entry, nil
}
