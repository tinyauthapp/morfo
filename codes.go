package morfo

import (
	"errors"
	"fmt"
	"time"
)

func (morfo *Morfo) createAuthorizeTicket(req AuthorizeRequest) (string, error) {
	ticket := cryptoRandString(32)

	err := morfo.cache.Store(ticket, req, 10*time.Minute)
	if err != nil {
		return "", fmt.Errorf("error adding ticket to cache: %v", err)
	}

	return ticket, nil
}

func (morfo *Morfo) getAuthorizeRequest(ticket string) (AuthorizeRequest, error) {
	entry, err := morfo.cache.Load(ticket)
	if err != nil {
		return AuthorizeRequest{}, fmt.Errorf("error getting ticket from cache: %v", err)
	}

	req, ok := entry.(AuthorizeRequest)
	if !ok {
		return AuthorizeRequest{}, errors.New("error getting authorize request from cache")
	}

	return req, nil
}

func (morfo *Morfo) deleteAuthorizeTicket(ticket string) error {
	err := morfo.cache.Delete(ticket)
	if err != nil {
		return fmt.Errorf("error deleting ticket from cache: %v", err)
	}
	return nil
}

type authorizeCodeEntry struct {
	Hash          string
	Scopes        []Scope
	RedirectURI   string
	ClientID      string
	Nonce         string
	CodeChallenge string
	Subject       string
	Userinfo      UserInformation
}

func (morfo *Morfo) createCode(req AuthorizeRequest, user UserInformation, sub string) (string, error) {
	code := cryptoRandString(32)

	entry := authorizeCodeEntry{
		Hash: sha256(code),
		Scopes: dedup[Scope](req.Scope, " ", func(p Scope) bool {
			return true
		}),
		RedirectURI: req.RedirectURI,
		ClientID:    req.ClientID,
		Nonce:       req.Nonce,
		Userinfo:    user,
		Subject:     sub,
	}

	if req.CodeChallenge != "" {
		if req.CodeChallengeMethod == "S256" {
			entry.CodeChallenge = req.CodeChallenge
		} else {
			entry.CodeChallenge = sha256(req.CodeChallenge)
			morfo.log.Warn("Using plain PKCE code challenge is not recommended, consider switching to S256", "client", req.ClientID)
		}
	}

	err := morfo.cache.Store(entry.Hash, entry, 1*time.Minute)
	if err != nil {
		return "", fmt.Errorf("error adding code to cache: %v", err)
	}

	return code, nil
}
