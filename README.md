# Morfo

[![License](https://img.shields.io/github/license/tinyauthapp/morfo)](./LICENSE)
[![Go Reference](https://img.shields.io/badge/Go-Reference-007d9c?logo=go&logoColor=white)](https://pkg.go.dev/github.com/tinyauthapp/morfo)
[![Latest Go module version](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fproxy.golang.org%2Fgithub.com%2Ftinyauthapp%2Fmorfo%2F%40latest&query=%24.Version&label=version&color=blue)](https://pkg.go.dev/github.com/tinyauthapp/morfo?tab=versions)
[![Open issues](https://img.shields.io/github/issues/tinyauthapp/morfo)](https://github.com/tinyauthapp/morfo/issues)

> [!WARNING]
> Morfo is not yet stable. Its API and behavior may change between versions.

Morfo is a Go library that turns your app into an [OpenID Connect](https://openid.net/specs/openid-connect-core-1_0.html)
provider. Other apps can sign users in through your existing login flow. Morfo powers
the OpenID Connect provider in [Tinyauth](https://github.com/tinyauthapp/tinyauth).

## How it works

Morfo targets the Basic OpenID Provider (OP) role. You register its `net/http`
handlers on your router. Here's how the authorization code flow works:

1. A client redirects the user to `BeginAuthorizationHandler`. Morfo validates the
   request and passes a one-time ticket and the allowed scopes to your
   `Handlers.Authorize` callback.
2. Your app handles login and consent, then posts the ticket as `morfo_ticket` to
   `CompleteAuthorizationHandler`. Morfo reads the signed-in user from `Providers.User`,
   gets their subject ID from `Helpers.Sub`, and redirects back to the client with a code.
3. The client exchanges the code for tokens at `TokenHandler`. It can then use the
   access token to request user details from `UserInfoHandler`.

Morfo uses your `Cache` for short-lived tickets and codes, and your `Storage` for
consent records and sessions. It also provides handlers for discovery, public keys
(JWKS), consent status, and logout.

## Getting started

### Run the example

With Go 1.27.3 or later, run:

```sh
git clone https://github.com/tinyauthapp/morfo.git
cd morfo
go run ./examples/basic
```

The [basic example](./examples/basic) starts an HTTPS server on `localhost:3000`
with a self-signed certificate, a test user, and in-memory storage.
[Open a sample authorization request][demo] to see the **Continue** button.
Clicking it redirects to Tinyauth on port 8000. To try the full login flow,
run [Tinyauth](./docker-compose.tinyauth.yaml) separately and start the login from there.

[demo]: https://localhost:3000/authorize?client_id=client1&response_type=code&scope=openid&redirect_uri=http%3A%2F%2Ftinyauth.127.0.0.1.sslip.io%3A8000%2Fapi%2Foauth%2Fcallback%2Fmorfo

### Add Morfo to your app

```sh
go get github.com/tinyauthapp/morfo@latest
```

Start with [the example's `main.go`](./examples/basic/main.go) to see how to pass
your HTTPS issuer, clients, callbacks, cache, and storage to `morfo.New` and register
the handlers. See [helpers.go](./examples/basic/helpers.go) for the callbacks.

## Contributing

Bug reports and pull requests are welcome. When [opening an issue](https://github.com/tinyauthapp/morfo/issues/new),
include your Go version, steps to reproduce the problem, and what you expected to happen.
Before submitting a pull request, format changed Go files with `gofmt` and run `go test ./...`.

## License

Morfo is licensed under the [Apache License 2.0](./LICENSE).
