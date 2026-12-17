package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/tinyauthapp/morfo"
)

// The issuer is the root URL of the IdP
const issuer = "https://localhost:3000"

// A simple client, your app could fetch it from configuration or a database
// but keep in mind that for now, Morfo only supports a pre-configured list
// of clients.
var clients = []morfo.Client{
	{
		ClientID:            "client1",
		ClientSecret:        "secret1",
		TrustedRedirectURIs: []string{"http://tinyauth.127.0.0.1.sslip.io:8000/api/oauth/callback/morfo"},
	},
}

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{}))

	m, err := morfo.New(morfo.Options{
		Issuer: issuer,
		Logger: log,

		// Providing empty structs (these can be omitted they are here
		// for documentation purposes) will result in in-memory keys
		// being generated.
		PrivateKey: morfo.CryptoKey{},
		PublicKey:  morfo.CryptoKey{},

		TokenExpiry: time.Hour,
		Clients:     clients,

		// The other values are not explicitly set so, Morfo will just enable all features
		Scopes: []morfo.Scope{
			morfo.ScopeOpenID,
			morfo.ScopeEmail,
			morfo.ScopeProfile,
		},

		Handlers: morfo.Handlers{
			Error:     new(errorHandler),
			Authorize: new(authorizeHandler),
			Logout:    new(logoutHandler),
		},
		Providers: morfo.Providers{
			User: new(userProvider),
		},
		Helpers: morfo.Helpers{
			Sub: new(subHelper),
		},

		// Usually, you would want an interface wrapping your Cache and Database of
		// choice.
		Cache:   newCache(),
		Storage: newStorage(),
	})

	if err != nil {
		log.Error("Failed to initialize morfo", "error", err)
		os.Exit(1)
	}

	mux := http.NewServeMux()

	// We only register the minimum required endpoints for a
	// functional IdP
	mux.HandleFunc("/authorize", m.BeginAuthorizationHandler)
	mux.HandleFunc("/authorize-complete", m.CompleteAuthorizationHandler)
	mux.HandleFunc("/token", m.TokenHandler)
	mux.HandleFunc("/userinfo", m.UserInfoHandler)

	cert, err := generateCert()
	if err != nil {
		log.Error("Failed to generate certificate", "error", err)
		os.Exit(1)
	}

	server := &http.Server{
		Addr:    ":3000",
		Handler: mux,
		TLSConfig: &tls.Config{
			// We need to run on TLS since the OpenID Connect specification
			// requires an HTTPS server
			Certificates: []tls.Certificate{cert},
		},
	}

	log.Info("Listening on https://localhost:3000")

	if err := server.ListenAndServeTLS("", ""); err != nil {
		log.Error("Failed to initialize morfo", "error", err)
		os.Exit(1)
	}
}

func generateCert() (tls.Certificate, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, err
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses: []net.IP{
			net.ParseIP("127.0.0.1"),
			net.ParseIP("::1"),
		},
		KeyUsage: x509.KeyUsageDigitalSignature |
			x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
		},
		SignatureAlgorithm: x509.SHA256WithRSA,
	}

	der, err := x509.CreateCertificate(
		rand.Reader, template, template, &priv.PublicKey, priv,
	)
	if err != nil {
		return tls.Certificate{}, err
	}

	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}
