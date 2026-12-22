# CodemoInbox

Standalone Cloudflare Workers + D1 (+ optional R2) organization mail server integrated with **Codemo Portal**.

## Architecture

- **Cloudflare Worker (`codemoinbox`)**: Serves the mail SPA (`dist/client`), API (`/api/*`), inbound email handler (`email()`), and scheduled tasks (`scheduled()`).
- **Cloudflare D1 (`codemoinbox`)**: Stores mailboxes, messages, domains, encrypted provider credentials, and federated Portal sessions.
- **Codemo Portal SSO & Admin Bridge**:
  - Verified Portal members launch CodemoInbox via short-lived, single-use ES256 `POST /api/auth/portal-sso` assertions.
  - Every federated request verifies live Portal authorization (`PORTAL_INTROSPECTION_URL`) and exact mailbox grants.
  - Codemo Portal Admin manages mailbox assignments, multi-API round-robin sending rotation (e.g., multiple Resend API keys), domains, and core settings through `/api/portal/admin/*`.

## Deployment (Cloudflare Workers with Static Assets)

Deploy as a **Cloudflare Worker with Static Assets** (via `wrangler.jsonc`), **not** as a static-only Pages site.

- Build command: `npm run build`
- Deploy command: `npx wrangler deploy`
- D1: `wrangler.jsonc` targets a fresh D1 database named `codemoinbox` and applies migrations (`src/worker/db/migrations/*`, including `0010_portal_sso.sql`) automatically on first request.

### Required Worker Secrets & Variables

Configure these in **Cloudflare Dashboard → Workers & Pages → `codemoinbox` → Settings → Variables and Secrets** matching your Codemo Portal environment:

| Name | Kind | Description |
| --- | --- | --- |
| `PORTAL_SSO_PUBLIC_KEY` | Secret | P-256 ES256 SPKI public key matching `OPENINBOX_SSO_PRIVATE_KEY` in Portal |
| `PORTAL_INTROSPECTION_SECRET` | Secret | Shared random secret matching `OPENINBOX_INTROSPECTION_SECRET` in Portal |
| `ENCRYPTION_KEY` | Secret | Generated automatically during `/setup`, or set manually for encrypting D1 secrets |
| `PORTAL_SSO_ISSUER` | Variable | Exact Portal origin (matches `PORTAL_URL`) |
| `PORTAL_ORIGIN` | Variable | Exact Portal origin (matches `PORTAL_URL`) |
| `PORTAL_SSO_AUDIENCE` | Variable | `codemo-openinbox` (matches `OPENINBOX_SSO_AUDIENCE`) |
| `PORTAL_INTROSPECTION_URL` | Variable | `<PORTAL_URL>/api/internal/openinbox/session` |

## Local Development & Verification

```sh
npm install
npm run typecheck
npm run lint
npm run build
```
