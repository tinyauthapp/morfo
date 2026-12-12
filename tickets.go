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
