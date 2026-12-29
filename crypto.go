package morfo

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	cryptoHash256 "crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/go-jose/go-jose/v4"
)

func cryptoRandString(length int) string {
	src := make([]byte, length)
	_, _ = rand.Read(src)
	return base64.RawURLEncoding.EncodeToString(src)[:length]
}

func sha256(token string) string {
	hasher := cryptoHash256.New()
	hasher.Write([]byte(token))
	return base64.RawURLEncoding.EncodeToString(hasher.Sum(nil))
}

func hybridTokenHash(token string) string {
	hash := cryptoHash256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(hash[:len(hash)/2])
}

func parsePrivateKey(key []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(key)
	if block == nil {
		return nil, errors.New("failed to parse pem block")
	}

	k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	}

	return k, nil
}

func encodePrivateKey(key *rsa.PrivateKey) ([]byte, error) {
	der := x509.MarshalPKCS1PrivateKey(key)
	if der == nil {
		return nil, errors.New("failed to marshal private key")
	}

	block := &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: der,
	}

	encoded := pem.EncodeToMemory(block)
	return encoded, nil
}

func parsePublicKey(key []byte) (*rsa.PublicKey, error) {
	block, _ := pem.Decode(key)
	if block == nil {
		return nil, errors.New("failed to decode public key")
	}

	switch block.Type {
	case "RSA PUBLIC KEY":
		p, err := x509.ParsePKCS1PublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse public key: %w", err)
		}
		return p, nil
	case "PUBLIC KEY":
		p, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse public key: %w", err)
		}
		t, ok := p.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("failed to parse public key")
		}
		return t, nil
	default:
		return nil, fmt.Errorf("unsupported public key type: %s", block.Type)
	}
}

func loadPrivateKey(content []byte, path string) (*rsa.PrivateKey, error) {
	if len(content) > 0 {
		return parsePrivateKey(content)
	}

	if path == "" {
		return rsa.GenerateKey(rand.Reader, 2048)
	}

	data, err := os.ReadFile(path)

	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("failed to read private key: %w", err)
	}

	if len(data) == 0 || errors.Is(err, os.ErrNotExist) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, fmt.Errorf("failed to generate private key: %w", err)
		}

		err = os.MkdirAll(filepath.Dir(path), 0700)
		if err != nil {
			return nil, fmt.Errorf("failed to create directory: %w", err)
		}

		encoded, err := encodePrivateKey(key)
		if err != nil {
			return nil, fmt.Errorf("failed to encode private key: %w", err)
		}

		err = os.WriteFile(path, encoded, 0600)
		if err != nil {
			return nil, fmt.Errorf("failed to write private key: %w", err)
		}

		return key, nil
	}

	return parsePrivateKey(data)
}

func loadPublicKey(content []byte, path string, private *rsa.PrivateKey) (*rsa.PublicKey, error) {
	if len(content) > 0 {
		return parsePublicKey(content)
	}

	if path == "" {
		return private.Public().(*rsa.PublicKey), nil
	}

	data, err := os.ReadFile(path)

	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("failed to read private key: %w", err)
	}

	if len(data) == 0 || errors.Is(err, os.ErrNotExist) {
		public := private.Public().(*rsa.PublicKey)

		der := x509.MarshalPKCS1PublicKey(public)
		if der == nil {
			return nil, errors.New("failed to marshal public key")
		}

		encoded := pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PUBLIC KEY",
			Bytes: der,
		})

		err = os.MkdirAll(filepath.Dir(path), 0700)
		if err != nil {
			return nil, fmt.Errorf("failed to create directory for public key: %w", err)
		}

		err = os.WriteFile(path, encoded, 0644)
		if err != nil {
			return nil, fmt.Errorf("failed to write private key: %w", err)
		}

		return public, nil
	}

	return parsePublicKey(data)
}

func setupKeys(privateMeta CryptoKey, publicMeta CryptoKey) (*rsa.PrivateKey, *rsa.PublicKey, error) {
	private, err := loadPrivateKey(privateMeta.Content, privateMeta.Path)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load private key: %w", err)
	}

	public, err := loadPublicKey(publicMeta.Content, publicMeta.Path, private)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load public key: %w", err)
	}

	if public.N.Cmp(private.N) != 0 || public.E != private.E {
		return nil, nil, fmt.Errorf("public key does not pair with private key")
	}

	return private, public, nil
}

func validatePKCE(codeChallenge string, codeVerifier string) bool {
	if codeChallenge == "" {
		return codeVerifier == ""
	}
	return codeVerifier != "" && subtle.ConstantTimeCompare([]byte(codeChallenge), []byte(sha256(codeVerifier))) == 1
}

func createJWK(publicKey *rsa.PublicKey) (jose.JSONWebKey, error) {
	jwk := jose.JSONWebKey{
		Key:       publicKey,
		Algorithm: string(jose.RS256),
		Use:       "sig",
	}

	thumbprint, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		return jose.JSONWebKey{}, fmt.Errorf("failed to generate thumbprint: %w", err)
	}

	jwk.KeyID = base64.RawURLEncoding.EncodeToString(thumbprint)

	return jwk, nil
}
