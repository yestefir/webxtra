# Webxtra WAF Console

<p align="center">
  <img src="public/brand/webxtra.svg" alt="Webxtra WAF" width="360">
</p>

Server-rendered management UI built with Vue 3 and Nuxt.

## Console language

The language selector on the sign-in page and dashboard switches between
English and Turkish. English is the default. The console remembers the
selection in the browser and uses it for navigation, forms, and date and number
formats. Management API diagnostics are in English.

Console translations live in [`app/locales`](app/locales). Add the same English
message key to `en.json` and `tr.json` when introducing interface text.

## Run with the WAF

Use the Compose setup in the repository root (`scripts/up.ps1` or
`scripts/up.sh`); see [Getting started](../../docs/getting-started.md). The
console shares the WAF container's network namespace, so it reaches the
loopback-only management API without publishing that port. Browsers reach it
through the WAF listener on `CONSOLE_HOST`. To stop it, set
`console_enabled=false` in the root `.env` and rerun the script.

## Develop

Copy `.env.example` to `.env` in `apps/console`. Generate a session password
with the following command and put its output in `NUXT_SESSION_PASSWORD` in
`.env`. Set `NUXT_WAF_API_URL` if your management API uses a different address.

```sh
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
```

```sh
npm ci
npm run dev        # http://127.0.0.1:5173
```

To preview the production build at the same address, stop the development
server first. The preview reads its host and port from `.env`.

```sh
npm run build
node --env-file=.env .output/server/index.mjs
```

| Variable | Default | Description |
|---|---|---|
| `NUXT_WAF_API_URL` | `http://127.0.0.1:9090` | Private address of the WAF management API |
| `NUXT_SESSION_PASSWORD` | required | Random secret of at least 32 bytes |

## Security model

- The browser submits the access and secret keys only to the console server.
- Nuxt keeps them in an encrypted `HttpOnly`, `SameSite=Strict` session cookie
  and [signs API requests](../../docs/api/README.md#authentication) on the server.
- In production the cookie is `Secure`, so serve the console over HTTPS or on a
  `localhost` address.
- Publish only the console. Keep the management port off host port mappings and
  reachable on the private container network only; non-loopback management
  listeners require TLS.

Use [Sites](../../docs/site-settings.md) to manage site drafts and publish changes. Global WAF settings live in the configuration file.

Webxtra uses a geometric W and X mark in the console and favicon.
