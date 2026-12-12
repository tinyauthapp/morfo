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

func (morfo *Morfo) getConsentEntry(r *http.Request, client Client, user UserInformation) (ConsentEntry, error) {
	entry, err := morfo.storage.GetConsent(r.Context(), client.ClientID, user.UserID)
	if err != nil {
		return ConsentEntry{}, fmt.Errorf("failed to get consent entry: %w", err)
	}
	return entry, nil
}
