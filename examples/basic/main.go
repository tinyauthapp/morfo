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

const issuer = "https://localhost:3000"

var clients = []morfo.Client{
	{
		ClientID:            "client1",
		ClientSecret:        "secret1",
		TrustedRedirectURIs: []string{"http://tinyauth.127.0.0.1.sslip.io:8000/api/oauth/callback/morfo"},
		Name:                "Client 1",
	},
}

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{}))

	m, err := morfo.New(morfo.Options{
		Issuer: issuer,
		Logger: log,

		// Morfo will generate in-memory keys if we don't specify a path or contents
		PrivateKey: morfo.CryptoKey{},
		PublicKey:  morfo.CryptoKey{},

		TokenExpiry: time.Hour,
		Clients:     clients,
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

		Cache:   newCache(),
		Storage: newStorage(),
	})

	if err != nil {
		log.Error("Failed to initialize morfo", "error", err)
		os.Exit(1)
	}

	mux := http.NewServeMux()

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
