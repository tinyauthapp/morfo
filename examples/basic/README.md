# Basic OP Example

This example demonstrates how to set up a fully functional OpenID Provider with
the minimum required configuration.

Everything runs in memory, including the cache, database, and cryptographic keys.

The provider runs at <https://localhost:3000> by default. A self-signed TLS certificate
is automatically generated on every startup.

The example comes with a preconfigured client and a default user (hard-coded).

### Client configuration

| Property             | Value                                                              |
|----------------------|--------------------------------------------------------------------|
| Client ID            | `client1`                                                          |
| Client Secret        | `secret1`                                                          |
| Trusted Redirect URI | `http://tinyauth.127.0.0.1.sslip.io:8000/api/oauth/callback/morfo` |

### User information

| Property       | Value                 |
|----------------|-----------------------|
| Username       | `some-local-user`     |
| User ID        | `some-local-user`     |
| Subject        | `sub:some-local-user` |
| Email          | `user@example.com`    |
| Email Verified | `true`                |

The example is well-commented to walk you through each part of the setup.

Feel free to experiment, modify the configuration, and use this example as a starting point
for your own OpenID Provider.
