# CatRealm Self-Hosted Server 🐱

Welcome to CatRealm Self-Hosted Server!

We have moved the Server Guide to https://catrealm.app/docs/#home

Any Server/Client Bugs can be issued at https://github.com/VanillaChan6571/CatRealm/issues/new/choose

## Central account sign-in

For central accounts to join a realm, run server version 1.8.8 or newer and set
`PUBLIC_URL` to the realm's exact external HTTPS origin (for example,
`https://realm.example.com`). Existing `PUBLIC_SERVER_URL` settings are also
accepted. When `SERVER_URL` is already that public origin, no override is needed.
The client obtains a realm-bound sign-in assertion from central; the server
verifies it with central before issuing a realm-local session.
In Pterodactyl, set the egg's **Public Realm URL** field when the panel uses an
internal `SERVER_URL` or a reverse proxy.

Central-linked Realm sessions now have a fixed expiry that `/api/auth/me` and
admin claims cannot extend. `CENTRAL_REALM_SHORT_SESSION` defaults to `false`,
which keeps new sessions at seven days while installed clients are updated.
After the mobile release with automatic Realm token re-exchange is available,
set it to `true` to issue 30-minute sessions from fresh Central assertions.
Existing tokens keep their original expiry, so the transition can take up to
seven days. A revoked Central session can use an already issued Realm token
until that expiry. A Central outage prevents new exchanges; with the short
session flag enabled, Realm access pauses after at most 30 minutes until
Central becomes available again.

## Multi-Realm Hosting (optional)

Run several independent realms from one install — each on its own port with its own database, sharing LiveKit and the uploads/UGC folders. Set `MULTI_REALM=true` in `.env` and see [docs/MULTI_REALM.md](docs/MULTI_REALM.md).

## Bots (optional)

Create bot accounts from Realm Settings → Bots (token shown once, regenerable), or drop plugin bots into `realm-plugins/<name>/` to run them with the server. Bots register slash commands, and users individually Allow/Deny what each bot may do to them. See [docs/BOTS.md](docs/BOTS.md).

## Push Notification Relay (optional)

When a CatRealm mobile user is @mentioned in a channel, your server can relay a push notification to their device via the central CatRealm server.

**Requirements:** The mentioned user must have a CatRealm central account (not a local-only account). Local account users do not have push tokens and will not receive push notifications.

Users authorize notification grants when linking their central account. The
server signs each notification request with its realm identity, and central
checks the recipient's grant. The old `PUSH_RELAY_SECRET` self-registration
flow is retired; do not configure it for new installations.
