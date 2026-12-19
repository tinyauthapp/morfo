package main

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/tinyauthapp/morfo"
)

// Very, very doubtful if you can call this...thing
// a storage but, it implements the Morfo interface
// so it's good enough.

type storage struct {
	cmu sync.RWMutex
	smu sync.RWMutex

	consentEntries []morfo.DatabaseConsentEntry
	sessionEntries []morfo.DatabaseSessionEntry
}

func newStorage() *storage {
	return &storage{
		consentEntries: []morfo.DatabaseConsentEntry{},
		sessionEntries: []morfo.DatabaseSessionEntry{},
	}
}

func (s *storage) getConsentEntryCallback(params morfo.DatabaseGetConsentEntryParams) (*morfo.DatabaseConsentEntry, int) {
	for idx, entry := range s.consentEntries {
		if entry.ClientID == params.ClientID && entry.UserID == params.UserID {
			return &entry, idx
		}
	}
	return nil, 0
}

func (s *storage) GetConsent(_ context.Context, params morfo.DatabaseGetConsentEntryParams) (morfo.DatabaseConsentEntry, error) {
	s.cmu.RLock()
	defer s.cmu.RUnlock()
	entry, _ := s.getConsentEntryCallback(params)
	if entry == nil {
		return morfo.DatabaseConsentEntry{}, errors.New("consent not found")
	}
	return *entry, nil
}

func (s *storage) UpsertConsent(_ context.Context, params morfo.DatabaseUpsertConsentEntryParams) error {
	s.cmu.Lock()
	defer s.cmu.Unlock()
	entry, idx := s.getConsentEntryCallback(morfo.DatabaseGetConsentEntryParams{
		ClientID: params.ClientID,
		UserID:   params.UserID,
	})
	if entry != nil {
		entry.Scope = params.Scope
		s.consentEntries[idx] = *entry
		return nil
	}
	entry = &morfo.DatabaseConsentEntry{
		ClientID:  params.ClientID,
		UserID:    params.UserID,
		Scope:     params.Scope,
		CreatedAt: time.Now().UTC().Unix(),
	}
	s.consentEntries = append(s.consentEntries, *entry)
	return nil
}

func (s *storage) DeleteSession(_ context.Context, sid string) error {
	s.smu.Lock()
	defer s.smu.Unlock()
	for idx, entry := range s.sessionEntries {
		if entry.SessionID == sid {
			s.sessionEntries = append(s.sessionEntries[:idx], s.sessionEntries[idx+1:]...)
		}
	}
	return nil
}

func (s *storage) CreateSession(_ context.Context, params morfo.DatabaseSessionEntry) (morfo.DatabaseSessionEntry, error) {
	s.smu.Lock()
	defer s.smu.Unlock()
	s.sessionEntries = append(s.sessionEntries, params)
	return params, nil
}

func (s *storage) UpdateSession(_ context.Context, params morfo.DatabaseUpdateSessionEntryParams) error {
	s.smu.Lock()
	defer s.smu.Unlock()
	var entry *morfo.DatabaseSessionEntry
	var idx int
	for i, e := range s.sessionEntries {
		if e.SessionID == params.SessionID {
			entry = &e
			idx = i
			break
		}
	}
	if entry == nil {
		return errors.New("session not found")
	}
	entry.AccessTokenHash = params.AccessTokenHash
	entry.RefreshTokenHash = params.RefreshTokenHash
	entry.AccessTokenExpiry = params.AccessTokenExpiry
	entry.RefreshTokenExpiry = params.RefreshTokenExpiry
	s.sessionEntries[idx] = *entry
	return nil
}

func (s *storage) GetSessionByAccessToken(_ context.Context, accessToken string) (morfo.DatabaseSessionEntry, error) {
	s.smu.RLock()
	defer s.smu.RUnlock()
	for _, entry := range s.sessionEntries {
		if entry.AccessTokenHash == accessToken {
			return entry, nil
		}
	}
	return morfo.DatabaseSessionEntry{}, errors.New("session not found")
}

func (s *storage) GetSessionByRefreshToken(_ context.Context, refreshToken string) (morfo.DatabaseSessionEntry, error) {
	s.smu.RLock()
	defer s.smu.RUnlock()
	for _, entry := range s.sessionEntries {
		if entry.RefreshTokenHash == refreshToken {
			return entry, nil
		}
	}
	return morfo.DatabaseSessionEntry{}, errors.New("session not found")
}
