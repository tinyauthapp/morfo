package morfo

import (
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

type cacheStoreType string

const (
	cacheTypeAuthorizeTicket   cacheStoreType = "authorize_ticket"
	cacheTypeAuthorizationCode cacheStoreType = "authorization_code"
	cacheTypeUsedCode          cacheStoreType = "used_code"
)

func (c cacheStoreType) to(i string) string {
	return string(c) + ":" + hex.EncodeToString([]byte(i))
}

type usedCodeEntry struct {
	Sub string
}

//func (c cacheStoreType) from(i string) string {
//	typ, enc, ok := strings.Cut(i, ":")
//	if !ok {
//		return ""
//	}
//	if cacheStoreType(typ) != c {
//		return ""
//	}
//	dec, err := hex.DecodeString(enc)
//	if err != nil {
//		return ""
//	}
//	return string(dec)
//}

func (morfo *Morfo) createAuthorizeTicket(req AuthorizeRequest) (string, error) {
	ticket := cryptoRandString(32)

	err := morfo.cache.Store(cacheTypeAuthorizeTicket.to(ticket), req, 10*time.Minute)
	if err != nil {
		return "", fmt.Errorf("error adding ticket to cache: %v", err)
	}

	return ticket, nil
}

func (morfo *Morfo) getAuthorizeRequest(ticket string) (AuthorizeRequest, error) {
	entry, err := morfo.cache.Load(cacheTypeAuthorizeTicket.to(ticket))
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
	err := morfo.cache.Delete(cacheTypeAuthorizeTicket.to(ticket))
	if err != nil {
		return fmt.Errorf("error deleting ticket from cache: %v", err)
	}
	return nil
}

type authorizeCodeEntry struct {
	Hash          string
	Scope         []Scope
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
		Scope: dedup[Scope](req.Scope, " ", func(p Scope) bool {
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

	err := morfo.cache.Store(cacheTypeAuthorizationCode.to(entry.Hash), entry, 1*time.Minute)
	if err != nil {
		return "", fmt.Errorf("error adding code to cache: %v", err)
	}

	return code, nil
}

func (morfo *Morfo) getCode(hash string) (authorizeCodeEntry, error) {
	entry, err := morfo.cache.Consume(cacheTypeAuthorizationCode.to(hash))
	if err != nil {
		return authorizeCodeEntry{}, fmt.Errorf("error getting code from cache: %v", err)
	}
	req, ok := entry.(authorizeCodeEntry)
	if !ok {
		return authorizeCodeEntry{}, errors.New("error getting authorize request from cache")
	}
	return req, nil
}

func (morfo *Morfo) getUsedCode(hash string) (*usedCodeEntry, error) {
	entry, err := morfo.cache.Load(cacheTypeUsedCode.to(hash))
	if err != nil {
		if errors.Is(err, CacheErrorNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("error getting used code from cache: %v", err)
	}
	typed, ok := entry.(usedCodeEntry)
	if !ok {
		return nil, fmt.Errorf("error getting used code from cache")
	}
	return &typed, nil
}

func (morfo *Morfo) markCodeUsed(hash string, sub string) error {
	err := morfo.cache.Store(cacheTypeUsedCode.to(hash), usedCodeEntry{
		Sub: sub,
	}, 5*time.Minute)
	if err != nil {
		return fmt.Errorf("error adding code to cache: %v", err)
	}
	return nil
}
