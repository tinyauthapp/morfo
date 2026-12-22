package morfo

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type DatabaseGetConsentEntryParams struct {
	ClientID string
	UserID   string
}

type DatabaseUpsertConsentEntryParams struct {
	ClientID string
	UserID   string
	Scope    string
}

type DatabaseConsentEntry struct {
	ClientID  string
	UserID    string
	Scope     string
	CreatedAt int64
}

type DatabaseSessionEntry struct {
	SessionID          string
	Subject            string
	AccessTokenHash    string
	RefreshTokenHash   string
	AccessTokenExpiry  int64
	RefreshTokenExpiry int64
	Scope              string
	ClientID           string
	Nonce              string
	UserInfoJSON       string
}

type DatabaseUpdateSessionEntryParams struct {
	SessionID          string
	AccessTokenHash    string
	RefreshTokenHash   string
	AccessTokenExpiry  int64
	RefreshTokenExpiry int64
}

type consentEntry struct {
	Scope     []Scope
	CreatedAt time.Time
}

type session struct {
	SessionID          string
	Subject            string
	AccessTokenHash    string
	RefreshTokenHash   string
	AccessTokenExpiry  time.Time
	RefreshTokenExpiry time.Time
	Scope              []Scope
	ClientID           string
	Nonce              string
	UserInfo           userInfoResponse
}

func (morfo *Morfo) getConsentEntry(r *http.Request, client Client, user UserInformation) (consentEntry, error) {
	entry, err := morfo.storage.GetConsent(r.Context(), DatabaseGetConsentEntryParams{
		ClientID: client.ClientID,
		UserID:   user.UserID,
	})
	if err != nil {
		if errors.Is(err, StorageErrorNotFound) {
			return consentEntry{}, StorageErrorNotFound
		}
		return consentEntry{}, fmt.Errorf("failed to get consent entry: %w", err)
	}
	return consentEntry{
		Scope: dedup[Scope](entry.Scope, " ", func(p Scope) bool {
			return true
		}),
		CreatedAt: time.Unix(entry.CreatedAt, 0),
	}, nil
}

func (morfo *Morfo) deleteSession(r *http.Request, sid string) error {
	err := morfo.storage.DeleteSession(r.Context(), sid)
	if err != nil {
		return fmt.Errorf("failed to delete session: %w", err)
	}
	return nil
}

func (morfo *Morfo) upsertContext(r *http.Request, client Client, user UserInformation, req authorizeRequest) error {
	err := morfo.storage.UpsertConsent(r.Context(), DatabaseUpsertConsentEntryParams{
		ClientID: client.ClientID,
		UserID:   user.UserID,
		Scope:    req.Scope,
	})
	if err != nil {
		return fmt.Errorf("failed to upsert context: %w", err)
	}
	return nil
}

func (morfo *Morfo) createSession(r *http.Request, ses session) error {
	databaseEntry := DatabaseSessionEntry{
		SessionID:          ses.SessionID,
		Subject:            ses.Subject,
		AccessTokenHash:    ses.AccessTokenHash,
		RefreshTokenHash:   ses.RefreshTokenHash,
		AccessTokenExpiry:  ses.AccessTokenExpiry.UTC().Unix(),
		RefreshTokenExpiry: ses.RefreshTokenExpiry.UTC().Unix(),
		Scope:              strings.Join(toStringArr[Scope](ses.Scope), " "),
		ClientID:           ses.ClientID,
		Nonce:              ses.Nonce,
	}

	userinfo, err := json.Marshal(ses.UserInfo)
	if err != nil {
		return fmt.Errorf("failed to marshal user info: %w", err)
	}

	databaseEntry.UserInfoJSON = string(userinfo)

	_, err = morfo.storage.CreateSession(r.Context(), databaseEntry)
	if err != nil {
		return fmt.Errorf("failed to create session: %w", err)
	}

	return nil
}

func (morfo *Morfo) getSessionByRefreshToken(r *http.Request, refreshToken string, clientID string) (session, error) {
	entry, err := morfo.storage.GetSessionByRefreshToken(r.Context(), sha256(refreshToken))
	if err != nil {
		if errors.Is(err, StorageErrorNotFound) {
			return session{}, StorageErrorNotFound
		}
		return session{}, fmt.Errorf("failed to get session by refresh token: %w", err)
	}

	ses := session{
		SessionID:          entry.SessionID,
		Subject:            entry.Subject,
		AccessTokenHash:    entry.AccessTokenHash,
		RefreshTokenHash:   entry.RefreshTokenHash,
		AccessTokenExpiry:  time.Unix(entry.AccessTokenExpiry, 0),
		RefreshTokenExpiry: time.Unix(entry.RefreshTokenExpiry, 0),
		Scope: dedup[Scope](entry.Scope, " ", func(p Scope) bool {
			return true
		}),
		ClientID: entry.ClientID,
		Nonce:    entry.Nonce,
	}

	if ses.ClientID != clientID {
		return session{}, ErrorInvalidGrant
	}

	if time.Now().After(ses.RefreshTokenExpiry) {
		return session{}, ErrorInvalidGrant
	}

	var userinfo userInfoResponse
	err = json.Unmarshal([]byte(entry.UserInfoJSON), &userinfo)
	if err != nil {
		return session{}, fmt.Errorf("failed to unmarshal user info: %w", err)
	}

	ses.UserInfo = userinfo
	return ses, nil
}

func (morfo *Morfo) updateSession(r *http.Request, ses session) error {
	err := morfo.storage.UpdateSession(r.Context(), DatabaseUpdateSessionEntryParams{
		SessionID:          ses.SessionID,
		AccessTokenHash:    ses.AccessTokenHash,
		RefreshTokenHash:   ses.RefreshTokenHash,
		AccessTokenExpiry:  ses.AccessTokenExpiry.UTC().Unix(),
		RefreshTokenExpiry: ses.RefreshTokenExpiry.UTC().Unix(),
	})
	if err != nil {
		return fmt.Errorf("failed to update session: %w", err)
	}
	return nil
}

func (morfo *Morfo) getSessionByAccessToken(r *http.Request, accessToken string) (session, error) {
	entry, err := morfo.storage.GetSessionByAccessToken(r.Context(), sha256(accessToken))
	if err != nil {
		if errors.Is(err, StorageErrorNotFound) {
			return session{}, StorageErrorNotFound
		}
		return session{}, fmt.Errorf("failed to get session by access token: %w", err)
	}

	ses := session{
		SessionID:          entry.SessionID,
		Subject:            entry.Subject,
		AccessTokenHash:    entry.AccessTokenHash,
		RefreshTokenHash:   entry.RefreshTokenHash,
		AccessTokenExpiry:  time.Unix(entry.AccessTokenExpiry, 0),
		RefreshTokenExpiry: time.Unix(entry.RefreshTokenExpiry, 0),
		Scope: dedup[Scope](entry.Scope, " ", func(p Scope) bool {
			return true
		}),
		ClientID: entry.ClientID,
		Nonce:    entry.Nonce,
	}

	if time.Now().After(ses.AccessTokenExpiry) {
		return session{}, ErrorInvalidGrant
	}

	var userinfo userInfoResponse
	err = json.Unmarshal([]byte(entry.UserInfoJSON), &userinfo)
	if err != nil {
		return session{}, fmt.Errorf("failed to unmarshal user info: %w", err)
	}

	ses.UserInfo = userinfo

	return ses, nil
}
