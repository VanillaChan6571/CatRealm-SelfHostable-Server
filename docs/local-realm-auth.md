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

## Claiming a local account from Central

On a mixed or Central-only Realm, a verified Central username takes precedence when it matches
a local username, regardless of letter case. The Realm gives the local account
an available `_local` alias (adding a number if needed) and gives the Central
account its exact Central username. The local account keeps its user ID,
history, roles, and credentials. Existing Central rows named `name_central`
are corrected on their next successful sign-in. A displaced local user can
sign in with the new alias. If they try the old name with the default local
account choice, the local login response returns `LOCAL_USERNAME_RENAMED` with
the alias to use only after their local password, TOTP, or recovery code proves
ownership; invalid credentials receive a generic error. Central-linked accounts use the explicit
`accountChoice: "central_fallback"` field for Realm-local fallback sign-in; the
default choice never authenticates a Central-linked account. This prevents a
shared password from selecting the wrong identity. Existing local sessions
remain valid, and active sockets reconnect to refresh the name. An existing
TOTP authenticator entry can retain the old label; its secret still works with
the new alias. Bare historical `@username` text now resolves to the Central
account, while ID-based mentions remain attached to the original user.

On a mixed or Central-only Realm, the signed-in Central user can open **Account
Claim** in server settings. The Realm exposes `GET /api/auth/account-claim` to
show whether the current Central Realm row has local fallback credentials and
whether it can be replaced by an existing local account. This status request
does not change either account. It also returns `realmUsername`, the exact name
to enter for local fallback sign-in. After Central sign-in, this matches the
canonical Central username. `renamedLocalAliases` lists local accounts
displaced by the Central name so their owners can identify the alias to use.

Every claim or credential change requires a fresh Central TOTP step-up and a
Realm assertion issued with `purpose: "account_claim"` for this Realm's origin.
An ordinary Realm login assertion is rejected. The client sends that assertion
as `token` to the Realm endpoint. Central's `/api/verify` response must confirm
the same purpose, audience, and Central user ID as the signed-in Realm session.

`POST /api/auth/account-claim/claim-local` accepts `{ token, username, method,
password?, code? }`. The user must also prove control of the existing local
account with its current password, TOTP code, or one-time recovery code. On
success, the local user ID, history, roles, and existing local credential are
preserved; its row becomes Central-linked with the exact Central username.
Channel mute and read positions and
forum read positions from both rows are combined. The temporary Central Realm
row is retired and its old sessions become invalid. The client then signs in to the
Realm again with a normal Central assertion. A Central Realm row that already
has meaningful Realm activity or privileges cannot be merged automatically;
the endpoint returns `ACCOUNT_CLAIM_CONFLICT` and leaves both rows unchanged.
Matching usernames alone never claims an account. A pending local TOTP setup
on the retired Central row is canceled by a successful claim.

`POST /api/auth/account-claim/password` accepts `{ token, password }` and sets
the Central-linked account's Realm-local fallback password. It applies the
same 15-character/72-byte rule as new registration. The TOTP enrollment
endpoints, `/account-claim/totp/start` and `/account-claim/totp/confirm`,
follow the registration QR/confirmation pattern and return eight recovery
codes once. They require a direct HTTPS Realm connection. Enrolling one method
replaces the other; TOTP is still a passwordless local sign-in method, not a
second factor added to a password. Credential changes invalidate older local
Realm sessions.

After enrollment, `POST /api/auth/login` with `accountChoice:
"central_fallback"` can issue a Realm-local fallback
session for the Central-linked row, including on Central-only Realms. Realm
bans and membership removal still apply. A local fallback session does not
recheck Central availability or revocation, so administrators must treat this
as an intentionally independent way to access the Realm.
