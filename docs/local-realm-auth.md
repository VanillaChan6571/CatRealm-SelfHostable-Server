# Local realm sign-in methods

Local accounts can be registered with a normal password or a realm-owned TOTP
authenticator. These credentials belong to the realm and are separate from
CatRealm Central accounts and Central's authenticator secrets. Existing local
password accounts continue to sign in with their current passwords.

## Password registration

`POST /api/auth/register` accepts `{ username, password }`. New passwords must
contain at least 15 Unicode characters and no more than 72 UTF-8 bytes (the
realm's bcrypt limit). The 15-character rule applies when creating a password;
older accounts are not forced to change their passwords to sign in.

## Authenticator registration

TOTP-only registration requires the realm's own HTTPS origin. The HTTP gateway
cannot be used for this flow because its gateway-to-realm leg is plain HTTP.
`GET /api/server` advertises `localTotpAuth: true` when the current connection
can use this method; clients hide the choice for older or HTTP realms.
When using a TLS reverse proxy, configure it to overwrite forwarded protocol
headers. Set `TRUST_PROXY=0` for direct connections, as described in the realm
server configuration.

1. `POST /api/auth/register/totp/start` with `{ username }` returns a 10-minute
   `enrollmentId`, QR image, and manual secret. No user row is created yet.
2. The user scans the QR. The authenticator label is
   `CatRealm - local:USERNAME REALM_NAME`.
3. `POST /api/auth/register/totp/confirm` with `{ enrollmentId, code }` creates
   the local account only after a valid six-digit code. It returns a realm
   session and eight one-time recovery codes, shown once.

`POST /api/auth/login` accepts `{ username, method: "password", password }` or
`{ username, method: "totp", code }`. A 32-character recovery code can be used
in the TOTP code field once. A TOTP code can also be accepted only once in its
time step. Failed login attempts are limited by IP and by username.

The TOTP seed is encrypted with the realm's `LOCAL_TOTP_ENCRYPTION_KEY`, which
is generated automatically in that realm's env file. Back up the database and
that key together. A missing or mismatched key stops the realm on startup
instead of making TOTP-only accounts appear to have invalid codes.

This is code-only sign-in, not two-factor authentication. It does not add TOTP
as a second step to local password accounts.
