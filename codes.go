package morfo

import (
	"encoding/hex"
	"encoding/json/v2"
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

func (morfo *Morfo) createAuthorizeTicket(req authorizeRequest) (string, error) {
	ticket := cryptoRandString(32)

	bytes, err := json.Marshal(req)
	if err != nil {
		return "", fmt.Errorf("failed to marshal authorize ticket: %w", err)
	}

	err = morfo.cache.Store(cacheTypeAuthorizeTicket.to(ticket), bytes, 10*time.Minute)
	if err != nil {
		return "", fmt.Errorf("error adding ticket to cache: %v", err)
	}

	return ticket, nil
}

func (morfo *Morfo) getAuthorizeRequest(ticket string) (*authorizeRequest, error) {
	entry, err := morfo.cache.Load(cacheTypeAuthorizeTicket.to(ticket))
	if err != nil {
		if errors.Is(err, CacheErrorNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("error getting ticket from cache: %v", err)
	}

	var req authorizeRequest
	err = json.Unmarshal(entry, &req)
	if err != nil {
		return nil, fmt.Errorf("error unmarshalling authorize ticket from cache: %v", err)
	}

	return &req, nil
}

func (morfo *Morfo) deleteAuthorizeTicket(ticket string) error {
	err := morfo.cache.Delete(cacheTypeAuthorizeTicket.to(ticket))
	if err != nil {
		return fmt.Errorf("error deleting ticket from cache: %v", err)
	}
	return nil
}

type authorizeCodeEntry struct {
	Hash          string          `json:"hash"`
	Scope         []Scope         `json:"scope"`
	RedirectURI   string          `json:"redirect_uri"`
	ClientID      string          `json:"client_id"`
	Nonce         string          `json:"nonce"`
	CodeChallenge string          `json:"code_challenge"`
	Subject       string          `json:"subject"`
	Userinfo      UserInformation `json:"userinfo"`
}

func (morfo *Morfo) createCode(req authorizeRequest, user UserInformation, sub string) (string, error) {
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

	bytes, err := json.Marshal(entry)
	if err != nil {
		return "", fmt.Errorf("error marshalling authorize ticket: %w", err)
	}

	err = morfo.cache.Store(cacheTypeAuthorizationCode.to(entry.Hash), bytes, 1*time.Minute)
	if err != nil {
		return "", fmt.Errorf("error adding code to cache: %v", err)
	}

	return code, nil
}

func (morfo *Morfo) getCode(hash string) (*authorizeCodeEntry, error) {
	entry, err := morfo.cache.Consume(cacheTypeAuthorizationCode.to(hash))
	if err != nil {
		if errors.Is(err, CacheErrorNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("error getting code from cache: %v", err)
	}

	var code authorizeCodeEntry
	err = json.Unmarshal(entry, &code)
	if err != nil {
		return nil, fmt.Errorf("error unmarshalling authorize ticket from cache: %v", err)
	}

	return &code, nil
}

func (morfo *Morfo) getUsedCode(hash string) (*usedCodeEntry, error) {
	entry, err := morfo.cache.Load(cacheTypeUsedCode.to(hash))
	if err != nil {
		if errors.Is(err, CacheErrorNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("error getting used code from cache: %v", err)
	}

	var used usedCodeEntry
	err = json.Unmarshal(entry, &used)
	if err != nil {
		return nil, fmt.Errorf("error unmarshalling used code from cache: %v", err)
	}

	return &used, nil
}

func (morfo *Morfo) markCodeUsed(hash string, sub string) error {
	bytes, err := json.Marshal(&usedCodeEntry{
		Sub: sub,
	})
	if err != nil {
		return fmt.Errorf("error marshalling authorize ticket: %w", err)
	}

	err = morfo.cache.Store(cacheTypeUsedCode.to(hash), bytes, 5*time.Minute)
	if err != nil {
		return fmt.Errorf("error adding code to cache: %v", err)
	}

	return nil
}
