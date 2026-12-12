package morfo

import (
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
