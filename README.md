# Canvas API Proxy

A Django app that lets developers reach a Canvas instance's API without ever
holding a Canvas developer key.

You register three developer keys in Canvas — one per access tier — pointed at
this host. Developers then register their own "apps" here, choose a tier, and go
through review. Once approved, an app runs a normal OAuth2 authorization-code
flow against **this** host; the proxy performs the real Canvas flow behind it
with the tier's key, stores the resulting Canvas token, and forwards the app's
API calls upstream.

The app never sees a Canvas token. Revoking its approval cuts it off at once.

An app can also front a **third-party API** instead of Canvas, with the same
registration and review, using credentials the developer supplies and Canvas
only to establish who the user is — see [External APIs](#external-non-canvas-apis).

---

## How the pieces fit

```
 developer's app                this proxy                       Canvas
 ───────────────                ──────────                       ──────
  GET /oauth2/auth  ─────────►  validate client_id +
   client_id, redirect_uri      redirect_uri, show a
   state, (PKCE)                consent screen naming
                                the app
                                      │
                                      └─────────────────────►  /login/oauth2/auth
                                                                (tier's dev key)
                                                                      │
                     GET /accounts/canvas/login/callback/ ◄────────┘
                                exchange code for a real
                                Canvas token, store it
                                encrypted, mint our own
                                      │
  redirect_uri?code=… ◄───────────────┘

  POST /oauth2/token ────────►  verify client secret /
   code, client creds           PKCE, return a *proxy*
                                access + refresh token
  ◄──────────── access_token

  GET /api/v1/courses ───────►  check tier rules, swap in
   Authorization: Bearer …      the Canvas token, forward ──►  /api/v1/courses
  ◄──────────── response        rewrite pagination links   ◄──
```

Three credentials, kept strictly apart:

| Credential | Held by | Stored as |
|---|---|---|
| Canvas developer key secret | the proxy | Fernet-encrypted |
| Canvas access/refresh token | the proxy | Fernet-encrypted |
| Proxy access/refresh token | the app | HMAC-SHA256 digest only |

---

## Setup

### 1. Install

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env      # then edit it
```

Generate the encryption key that protects stored Canvas tokens:

```bash
.venv/bin/python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

### 2. Create three developer keys in Canvas

In Canvas: **Admin → Developer Keys → + Developer Key → + API Key**. Create one
per tier. Each one needs:

- **Redirect URIs**: `https://your-proxy-host/accounts/canvas/login/callback/`
  — this one URI and nothing else, on all three keys, in the multi-line
  *Redirect URIs* box rather than the legacy single-value field. Canvas matches
  it exactly, so a missing or extra trailing slash fails. `check_canvas_keys`
  below verifies this for you.

  Dashboard sign-in and app authorization both return to this address; the
  proxy tells them apart by the `state` it issued, so one URI covers both.
- **Scopes**: tick *Enforce Scopes* and select the scopes appropriate to that
  tier. The `full` tier's key is the one to leave unscoped, if you want one.

Put the key IDs and secrets in `.env` as `CANVAS_KEY_<TIER>_ID` / `_SECRET`.

### 3. Migrate and seed

```bash
set -a && . ./.env && set +a
.venv/bin/python manage.py migrate
.venv/bin/python manage.py seed_tiers      # reads the keys out of the environment
.venv/bin/python manage.py createsuperuser # your first staff reviewer
```

`seed_tiers` creates three tiers — `read_basic`, `read_write`, `full` — with
starter method and path rules. Re-running it refreshes credentials and
descriptions but leaves your rule edits alone; pass `--reset-rules` to overwrite.

### 4. Run

```bash
.venv/bin/python manage.py runserver
```

For production, see Docker below.

---

## Docker

```bash
cp .env.example .env      # fill in the domain, keys and passwords
docker compose up -d
```

Three containers: the app under gunicorn, Postgres, and Redis. The app joins the
external `web` network so a reverse proxy can reach it; Postgres and Redis stay
on a private network with no route in. Nothing is published to the host — the
only way in is through your proxy.

The entrypoint waits for Postgres, applies migrations, and runs `seed_tiers`, so
a fresh volume comes up ready. Static files are baked into the image at build
time and served by whitenoise, since the reverse proxy has no access to them.
`/healthz` backs the container healthcheck.

Create the shared network once if you don't already have it:

```bash
docker network create web
```

### Nginx Proxy Manager

Add a Proxy Host:

| Field | Value |
|---|---|
| Domain Names | `canvas-proxy.example.edu` |
| Scheme | `http` |
| Forward Hostname | `canvas-proxy` |
| Forward Port | `8000` |
| Block Common Exploits | on |
| Websockets Support | off |
| SSL | request a Let's Encrypt certificate, Force SSL on |

NPM must be on the `web` network too — it resolves `canvas-proxy` by container
name. Then set in `.env`, to match the domain exactly:

```
PROXY_BASE_URL=https://canvas-proxy.example.edu
DJANGO_ALLOWED_HOSTS=canvas-proxy.example.edu
CSRF_TRUSTED_ORIGINS=https://canvas-proxy.example.edu
```

`PROXY_BASE_URL` is what the proxy tells Canvas its redirect URI is, so it has
to match the developer keys exactly, https included.

### Check the developer keys

```bash
docker compose exec canvas-proxy python manage.py check_canvas_keys
```

Asks Canvas to start an authorization for each tier and reports what it says.
No user is involved and no flow is completed, so it is safe to run any time.
It distinguishes the two mistakes that look identical from the outside — a key
Canvas doesn't recognise, and a key whose Redirect URIs don't include this
proxy's callback.

### First staff account

```bash
docker compose exec canvas-proxy python manage.py createsuperuser
```

### Two failure modes worth recognising

- **Every form POST returns a bare 403.** Cookies are marked `Secure` but the
  app is being served over plain http. Either finish the TLS setup, or set
  `SECURE_COOKIES=0` and `SECURE_SSL_REDIRECT=0` while testing.
- **The browser bounces between http and https forever.** `SECURE_SSL_REDIRECT`
  is on with no TLS terminator in front, or NPM isn't sending
  `X-Forwarded-Proto`. Check `BEHIND_TLS_PROXY=1`.

### Verifying the image

```bash
./tools/e2e/run-docker.sh
```

Builds the image, brings up the whole stack under a separate compose project
against a stand-in Canvas, drives the full authorization chain over HTTP, and
tears itself down. It never touches your `.env` or a running deployment.

---

## Access tiers

A tier is one Canvas developer key plus the limits imposed on apps using it.
Canvas enforces the key's own scopes upstream; the tier's method and path rules
are a **second, proxy-side gate**, so one broadly-scoped key can still back a
narrow tier.

Defaults from `seed_tiers`:

| Tier | Methods | Reach |
|---|---|---|
| `auth_only` | `GET`, `HEAD` | own profile only |
| `read_only` | `GET`, `HEAD` | exactly the key's scopes: profile, courses, enrolments, sections, files and downloads, modules, pages, planner, calendar and more |
| `read_write` | `GET`, `HEAD`, `POST`, `PUT`, `DELETE` | everything `read_only` reaches, plus course and assignment writes, submissions (including grading), group categories and group members, and account-level course creation |

The `read_only` and `read_write` path rules are generated from each tier's
scopes, one rule per scope, so the proxy allows exactly what the Canvas key
does. Canvas file downloads (`/files/:id/download` and its course, group,
user, assignment and assessment-question forms) sit outside `/api/`, and the
proxy serves them at the same paths on its own host. See
[docs/canvas_keys.md](docs/canvas_keys.md) for each key's scopes.

Rules are editable per tier in the Django admin:

- **`allowed_methods`** — HTTP methods the tier may use. Empty means all.
- **`path_rules`** — allowlist of `{"methods": [...], "pattern": "regex"}`,
  matched against the upstream path. Empty means every path.
- **`denied_patterns`** — checked first, and always wins.
- **`allow_masquerade`** — whether `as_user_id=` may be used. Off by default;
  a Canvas admin key plus masquerade is full impersonation.

`/api/graphql` is denied on the two narrow tiers, since GraphQL would otherwise
route around the REST path rules entirely.

---

## External (non-Canvas) APIs

A registered app can instead front a third-party API. The developer supplies the
API's base URL and, if it needs them, credentials; the proxy stores those
encrypted and attaches them to each request. Their frontend never ships an API
key to the browser.

Canvas still guards the front door. Users sign in through Canvas exactly as they
would for a Canvas app, so only people at your institution can use it — but the
proxy asks Canvas for identity only, revokes that token the moment it has a name
and user id, and stores no Canvas token at all.

Register one at **Register an app → A different API**:

| Field | Meaning |
|---|---|
| API base URL | Must be https and resolve to a public address |
| HTTP methods | Only what the app needs; write access is granted here |
| Credential style | none, Bearer, HTTP Basic, custom header, or query parameter |
| Client id / secret | Optional, depending on the style. Secret is stored encrypted |
| Redirect URIs | Exactly as for a Canvas app |

Once approved, the flow is identical to the Canvas one — the same
`/oauth2/auth` and `/oauth2/token` endpoints — but requests go to `/ext/`:

```bash
curl https://your-proxy-host/ext/some/endpoint \
  -H "Authorization: Bearer <access_token>"
```

Everything after `/ext` is appended to the registered base URL, so with a base
of `https://api.example.com/v2` that request reaches
`https://api.example.com/v2/some/endpoint`. `Link` headers pointing at the API
come back rewritten to the proxy.

### Worked example: an API that just wants a key

Most APIs students reach for have no OAuth at all — they take a key in the
query string or a header. Giphy is the usual shape:

```
https://api.giphy.com/v1/gifs/search?api_key=KEY&q=cheeseburgers
```

Register it as:

| Field | Value |
|---|---|
| API base URL | `https://api.giphy.com/v1` |
| Credential style | Query parameter |
| Header/parameter name | `api_key` |
| API secret / key | the Giphy key |
| Methods | `GET` |

The frontend then asks for the rest of the URL and nothing else:

```js
fetch("https://your-proxy-host/ext/gifs/search?q=cheeseburgers&limit=5", {
  headers: { Authorization: `Bearer ${accessToken}` },
})
```

and the proxy sends
`https://api.giphy.com/v1/gifs/search?q=cheeseburgers&limit=5&api_key=KEY`.

One registration covers the whole API — `/ext/gifs/trending` works the same way.
The key stays server-side: it is never in the page, never in a response header,
and never written to the audit log, which records only the caller's own query
string. A caller that tries to supply `api_key` itself is refused rather than
having it silently overridden.

### Calling from a browser

Frontends are the point of this, so the API surface sends CORS headers:
`/ext/`, `/api/`, `/oauth2/token`, `/oauth2/revoke` and `/oauth2/metadata`.
Preflights are answered directly and never reach the proxy view.

The permitted origins are not configured separately — they are the origins of
approved apps' **registered redirect URIs**. Anything trusted enough to receive
an authorization code is trusted enough to read a response, and both come from
the same reviewed list. So a frontend on `https://student.github.io` works as
soon as a redirect URI on that origin is approved. Approving or suspending an
app takes effect immediately rather than at the next cache expiry.

The dashboard and consent screens are deliberately left out, and
`Access-Control-Allow-Credentials` is never sent: authorization is by bearer
token, so allowing cookies cross-origin would expose a signed-in dashboard
session to every approved app's origin for no benefit.

Browser apps should register as **public clients**, which requires PKCE and
issues no client secret — a secret shipped to a browser is not a secret.

### Anonymous access (no sign-in)

Some frontends have no reason to make every visitor sign in to Canvas just to
search for a GIF. An external app can **request anonymous access** on its
registration. If a reviewer approves the request — a separate checkbox from
approving the app — the app is also served at

```
/ext/public/<client_id>/<path>
```

with no bearer token. Instead, the request must carry an `Origin` that matches
one of the app's registered redirect URIs. The stored credentials are attached
exactly as on `/ext/`, and the same method and path rules, query-parameter
guard and per-app rate limit apply.

Turning the request on for an approved app leaves the app approved for
signed-in use. Only the anonymous route waits, in its own section of the review
queue. Turning it off withdraws the grant at once. Any later re-review (for
example after changing redirect URIs) decides it afresh.

The `Origin` check keeps *other websites* from spending the key through
visitors' browsers. It does not stop a script outside a browser, which can send
any `Origin` it likes. The rate limit is the real ceiling, so approve it only
for keys where that exposure is acceptable.

The two prefixes are not interchangeable. A token for an external app is
rejected at `/api/`, and a Canvas token is rejected at `/ext/`, so a Canvas
grant can never be spent against an arbitrary third-party host.

### Why the base URL is restricted

Without a guard this feature would be an SSRF tool with a Canvas login on the
front: the proxy runs inside a private Docker network, so a base URL of
`http://postgres:5432`, `http://127.0.0.1` or the cloud metadata address
`http://169.254.169.254/` would reach things the student cannot otherwise
touch. So the host is resolved and every address it returns must be public —
checked when the app is registered, and **again on every request**, because the
address behind a name can change after a reviewer has approved it. A name that
answers with both a public and a private address is refused outright.

A reviewer still has to judge the one thing the proxy cannot: whether a public
host is one the institution wants called with these credentials.

## Using the proxy (for app developers)

Sign in at `/`, register an app, wait for approval. Then:

**1. Send the user to authorize**

```
https://your-proxy-host/oauth2/auth
  ?client_id=<client_id>
  &response_type=code
  &redirect_uri=<exactly as registered>
  &state=<random>
```

Public clients (SPA, mobile, CLI) must also send `code_challenge` and
`code_challenge_method=S256`.

**2. Exchange the code**

```bash
curl -X POST https://your-proxy-host/oauth2/token \
  -d grant_type=authorization_code \
  -d client_id=... -d client_secret=... \
  -d redirect_uri=... -d code=...
```

Returns `access_token`, `refresh_token`, `expires_in`, and a `user` block
shaped like Canvas's own token response.

**3. Call the API**

```bash
curl https://your-proxy-host/api/v1/users/self/profile \
  -H "Authorization: Bearer <access_token>"
```

Every path under `/api/` maps to the same path on the Canvas host. Pagination
`Link` headers are rewritten to point back at the proxy, so cursoring works
unchanged. File-download redirects to presigned storage URLs pass through
untouched.

`/login/oauth2/auth` and `/login/oauth2/token` are accepted as aliases, so a
client written against Canvas directly can often be repointed by changing only
its base URL.

### Personal tokens (for scripts)

A script that would otherwise use a Canvas personal access token -- with
`canvasapi`, say -- can use a personal token from `/tokens/` instead. The user
picks an access level, a label and a lifetime (8 hours to 7 days, capped by
`PERSONAL_TOKEN_MAX_TTL`), confirms on Canvas, and is shown the token once:

```python
from canvasapi import Canvas

canvas = Canvas("https://your-proxy-host", token)
```

[`docs/examples/favorite_courses.py`](docs/examples/favorite_courses.py) is a
complete example: it lists the user's favorite courses with a Read-only token.
A personal token carries only the Canvas scopes its tier requests, so some
`canvasapi` helpers fail with "Insufficient scopes": `get_current_user()`, for
one, fetches `/users/self`, which no tier requests. The example shows a way
round that.

There is no separate trust path behind this. Each tier gets one built-in app,
owned by a disabled `personal-tokens` user and created on first use, whose
redirect URI is the proxy's own `/tokens/callback`; the token comes out of the
same consent screen, Canvas flow, PKCE check and grant as any other app's, and
the tier's path and method rules apply to it as usual. The tokens cannot be
refreshed. Revoking the last live one revokes the Canvas token at once, and
`prune_expired` does the same for grants whose tokens have all lapsed.

All of a tier's personal tokens share that one app, and so share its
per-app rate limit.

A tier can require approval for personal tokens
(`AccessTier.personal_tokens_need_approval`; on for Read/write). On such a
tier, a user without approval who asks for a token files a request with a
reason instead. Staff approve or reject it from the review queue or the admin.
Approval is per user and tier and lasts until withdrawn, so an approved user
creates tokens as on any other tier. Withdrawing it revokes that user's
personal tokens on the tier, and their Canvas grant. Staff need no approval.

---

## Security properties

**Redirect URIs** are matched exactly — no wildcards, no prefix matching, no
trailing-slash forgiveness. Non-localhost URIs must be HTTPS. If the
`redirect_uri` doesn't match, the proxy renders an error page rather than
redirecting, so it can't be used as an open redirect.

**Approval is load-bearing.** Editing an approved app's redirect URIs, tier, or
client type puts it back in the review queue, because the approval no longer
describes the app that was approved.

**Codes and tokens.** Authorization codes are single-use and live 60 seconds.
Refresh tokens rotate on every use. Replaying either one is treated as evidence
of a leak: the whole Canvas grant is revoked, upstream as well as locally.

**One Canvas token per user per app.** Canvas lists every live token as its own
row under the user's Approved Integrations. When a user authorizes an app they
have already authorized, the fresh Canvas token replaces the old one on their
existing grant and the old one is revoked; proxy tokens issued earlier (on
another device, say) keep working. Apps sharing a tier each hold their own
token, so a user sees one row per app, all labelled with the tier's developer
key name.

**At rest.** Canvas tokens and developer-key secrets are Fernet-encrypted.
Proxy-issued tokens are stored only as HMAC digests keyed by `SECRET_KEY`, so a
database dump yields no usable credential. Client secrets go through Django's
password hasher and are shown exactly once.

**In transit.** The app's bearer token is never forwarded upstream; the Canvas
token is never returned downstream. Cookies, `Authorization`, and
`X-Forwarded-*` headers from the caller are stripped before forwarding, and
`Set-Cookie` is stripped on the way back. An inline `?access_token=` parameter
is refused outright.

**Containment.** Suspending an app revokes every Canvas grant it holds. Disabling
a tier stops every app on it. Revoking the developer key in Canvas kills that
whole tier upstream, which is why the tiers exist as separate keys.

**Audit.** Every proxied call is recorded — app, Canvas user, method, path,
status, duration, and the denial reason if refused — visible in the admin, on
the app's own page, and to reviewers.

---

## Operations

Run daily from cron:

```bash
docker compose exec -T canvas-proxy python manage.py prune_expired
```

Deletes spent authorization state, long-dead tokens, and request logs past
`REQUEST_LOG_RETENTION_DAYS`. Also revokes, at Canvas, any grant left with no
usable or refreshable proxy token, so abandoned authorizations drop out of
users' Approved Integrations. Dead refresh tokens are kept 7 days so replay
detection still has something to match.

A Canvas access token can only be revoked while it is still valid, so an
expired one is refreshed first and the fresh token revoked; otherwise Canvas
answers 401 and the integration stays listed.

Once, after upgrading from a version that let re-authorizations pile up, fold
each user's duplicate grants for an app into the newest one:

```bash
docker compose exec -T canvas-proxy python manage.py fold_duplicate_grants --dry-run
docker compose exec -T canvas-proxy python manage.py fold_duplicate_grants
```

Proxy tokens issued against the older grants move onto the kept one and keep
working; the older Canvas tokens are revoked.

Two things worth knowing:

- `RATE_LIMIT_PER_MINUTE` uses the Django cache. The default LocMemCache is
  per-process, so the effective limit multiplies by your worker count — point
  `CACHE_BACKEND` at Redis if you run more than one.
- `GET /oauth2/auth` writes a short-lived row before showing the consent screen,
  so an unauthenticated flood can grow that table between prunes. If that
  matters for your exposure, rate-limit the endpoint at the edge.

---

## Tests

```bash
.venv/bin/python manage.py test
```

247 tests, no network access — Canvas is mocked at the `canvasclient` boundary.
They cover the full authorization chain, tier enforcement, header and query
filtering, pagination rewriting, code/refresh replay handling, PKCE, the
approval workflow, and ownership boundaries on the dashboard. For external
apps they also cover the SSRF guard (private, loopback, link-local and
mixed-answer DNS), each credential style, the separation between the `/api/`
and `/ext/` prefixes, and CORS origin derivation.

There are also two end-to-end checks that run a stand-in Canvas and drive the
whole chain over HTTP against a throwaway database — one against a plain Django
server, one against the built container image:

```bash
./tools/e2e/run.sh          # source
./tools/e2e/run-docker.sh   # the image, with Postgres and Redis
```

It asserts the things unit tests can't quite reach — that the Canvas token never
appears in any response, that a raw Canvas token is rejected by the proxy, that
pagination links come back rewritten, and that revocation actually kills a live
token.

---

## Layout

```
config/        settings, root URLs
accounts/      custom user, Canvas sign-in for the dashboard
registry/      access tiers, app registration (Canvas and external), review
oauth/         authorize / callback / token / revoke, grant + token storage
gateway/       the proxy views, policy enforcement, SSRF guard, rate limit, audit
canvasclient/  Canvas OAuth + REST wrapper, encryption helpers
templates/     dashboard, consent screen
tools/e2e/     fake Canvas + live-server integration checks
Dockerfile     gunicorn image, statics baked in at build
docker-compose.yml        app + Postgres + Redis, on the `web` network
docker-compose.smoke.yml  verification overlay, adds the stand-in Canvas
```
