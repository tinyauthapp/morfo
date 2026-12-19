package morfo

import (
	"errors"
)

type Client struct {
	ClientID                      string
	ClientSecret                  string
	TrustedRedirectURIs           []string
	TrustedPostLogoutRedirectURIs []string
	SkipConsent                   bool
	Name                          string
	SectorIdentifier              string
}

func (c Client) validate() error {
	if c.ClientID == "" {
		return errors.New("client id is required for client")
	}
	if c.ClientSecret == "" {
		return errors.New("client secret is required for client")
	}
	return nil
}

func createClientsMap(clients []Client) map[string]Client {
	clientsMap := make(map[string]Client)

	for _, client := range clients {
		clientsMap[client.ClientID] = client
	}

	return clientsMap
}
