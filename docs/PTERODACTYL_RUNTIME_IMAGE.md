# Pterodactyl Runtime Image

CatRealm now includes a public Pterodactyl runtime image definition that adds the OS tools the server expects at runtime:

- `ffmpeg`
- `livekit-server`
- `yt-dlp`
- `git`
- `python3`
- `make`
- `g++`

The Dockerfile lives at:

- `docker/pterodactyl-yolk/Dockerfile`

The GitHub Actions workflow publishes these tags to GHCR:

- `ghcr.io/vanillachan6571/catrealm-selfhostable-server-yolk:nodejs_24` (recommended, Node.js 24 LTS)
- `ghcr.io/vanillachan6571/catrealm-selfhostable-server-yolk:nodejs_26` (preview of the next runtime, not offered by the egg yet)
- `ghcr.io/vanillachan6571/catrealm-selfhostable-server-yolk:nodejs_20` (legacy, for servers that have not switched yet)

The Node 24 and 26 images build directly on the official `node` Alpine images, because the upstream Pterodactyl yolks stop at Node 20.

## Why this exists

Pterodactyl runs the egg install script in an installer container, but your server actually runs in a separate runtime image.

That means adding `apt-get install ffmpeg` to the egg install script alone does not guarantee `ffmpeg` exists in the runtime container after deployment.

Using a custom runtime image fixes that permanently.

## New servers

Import the CatRealm egg and pick one of the `CatRealm Runtime` image options from the egg image list.

For central-account sign-in, set the egg's **Public Realm URL** to the exact
external HTTPS origin users join. The installer writes this as `PUBLIC_URL`;
the internal `SERVER_URL` generated from the allocated port is not a valid
central sign-in audience. Reimport the current egg if that field is missing.

## Bundled LiveKit

The CatRealm runtime image includes `livekit-server`, so one Pterodactyl server can run CatRealm plus LiveKit media together. LiveKit still runs as a sidecar process; it is not embedded into the CatRealm Node process.

Set these visible egg variables for bundled mode:

- `HOST_LIVEKIT_MEDIA=true`
- `LIVEKIT_PUBLIC_HOST`: public hostname clients use for LiveKit. Leave empty to reuse `SSL_DOMAIN`; only set it when media uses a different hostname.
- `LIVEKIT_SIGNALING_PORT`: internal LiveKit signaling port, default `7880/tcp`. CatRealm proxies `/rtc` over the normal CatRealm HTTPS port.
- `LIVEKIT_RTC_TCP_PORT`: default `7881/tcp`.
- `LIVEKIT_RTC_UDP_PORT_START`: default `50000/udp`.
- `LIVEKIT_RTC_UDP_PORT_END`: default `50000/udp`. Set this higher only when every UDP port in the range is allocated.
- `CATREALM_EXPERIMENTAL_WHIP_SIMULCAST=false`: optional experiment that lets CatRealm Encoding use LiveKit Ingress transcoding to publish lower-bitrate simulcast layers for viewers. Leave it off unless the host has CPU headroom.

When bundled mode starts, `scripts/pterodactyl-bootstrap.js` writes `data/livekit.yaml`, starts `livekit-server --config data/livekit.yaml`, and sets CatRealm's `MEDIA_LIVEKIT_*` environment variables automatically. The client-facing LiveKit URL uses CatRealm's HTTPS port, and CatRealm proxies `/rtc` traffic internally to the bundled LiveKit process.

The external LiveKit URL, API key, API secret, and token TTL variables remain in the egg for advanced deployments, but they are hidden from regular server users. In bundled mode CatRealm generates and persists the LiveKit API secret automatically.

If a server should use CatRealm central LiveKit instead of hosting local media, set `CENTRAL_LIVEKIT_FALLBACK=true` and set `PUBLIC_URL` to the realm's external HTTPS origin. The realm enrolls itself with central on first use; `CENTRAL_MEDIA_RELAY_SECRET` is only needed for an explicitly issued key. That fallback covers both voice and theater rooms.

Pterodactyl port requirements for bundled mode:

- Allocate `LIVEKIT_RTC_TCP_PORT` as TCP.
- Allocate the full UDP range from `LIVEKIT_RTC_UDP_PORT_START` through `LIVEKIT_RTC_UDP_PORT_END`. For one UDP allocation, set both values to the same port.

The signaling port is internal in the bundled setup and usually does not need public allocation. The CatRealm HTTPS port must remain public because it carries both CatRealm traffic and LiveKit `/rtc` signaling. `LIVEKIT_RTC_TCP_PORT` and the UDP range still need public allocation because WebRTC media uses those ports directly.

For small Pterodactyl hosts, a single UDP media port is the safest default because Docker exposes only allocated ports. CatRealm writes LiveKit's internal config with an exclusive upper bound, so `50000` to `50000` in the egg still binds only UDP `50000`. For more concurrent media sessions, allocate a contiguous UDP range and set start/end to exactly that range. LiveKit's official port guidance is at https://docs.livekit.io/home/self-hosting/ports-firewall/.

Do not put the LiveKit API secret in client-side config. CatRealm mints participant tokens server-side.

## Existing deployed servers

Existing servers will keep using their current runtime image until you change it in the panel.

To move an existing server:

1. Update or re-import the CatRealm egg.
2. Change the server Docker image to one of the CatRealm runtime tags above.
3. Rebuild or reinstall the server so Pterodactyl recreates the container on that image.
4. If the server is moving from Node 20 to Node 24, no manual step is needed: on first start the bootstrap detects that `better-sqlite3` was built for the old Node version and rebuilds it.
5. Start the server and confirm startup logs show `yt-dlp`, `ffmpeg`, and `livekit-server` detected.

## Manual build

If you want to publish your own image instead of using GHCR:

```bash
docker build \
  -f docker/pterodactyl-yolk/Dockerfile \
  --build-arg NODE_VERSION=24.24.0 \
  -t your-registry/catrealm-selfhostable-server-yolk:nodejs_24 \
  .
```

Then push that image and point your egg at it.
