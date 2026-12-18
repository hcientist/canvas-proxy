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

Returns `access_token`, `expires_in`, and a `user` block shaped like Canvas's
own token response, plus a `refresh_token` if the app gets them (below).

**Refresh tokens are opt-in.** A registration asks for them with *Request
refresh tokens*, unticked by default; reviewers see the request, and changing
it sends the app back for review. Without one, the user signs in again when
the access token expires (an hour). Apps registered before the option existed
were migrated as having asked. A request is honoured only while the proxy
keeps Canvas refresh tokens (`CANVAS_KEEP_REFRESH_TOKENS`, below); while it
doesn't, the form says so, but still records the request in case that changes.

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
database dump yields no usable *API* credential. It does still yield live
dashboard sessions; see [Security analysis](#security-analysis-liabilities-and-blast-radius).
Client secrets go through Django's password hasher and are shown exactly once.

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

## Security analysis: liabilities and blast radius

The section above describes what the proxy defends against. This one sets out
what it puts at risk. Citations are `file:line` as of commit `cbb70cd`.

The proxy exists so that developers never hold a Canvas developer key or a
Canvas token. The price is that **this host holds all of them.** Every Canvas
token that any user has granted to any app, the developer-key secrets that can
renew those tokens, and the key that decrypts both all sit on one server. In
the normal design each app would hold only its own users' tokens. A breach of
one app would then expose one app's users. A breach of this proxy exposes every
user of every app on every tier.

### What it holds

| # | Secret | Where it lives | Protection | What it unlocks | Source |
|---|---|---|---|---|---|
| 1 | `TOKEN_ENCRYPTION_KEY` (Fernet) | `.env`, container environment | none (plaintext) | Decrypts rows 3, 4, 5 and 6 | [config/settings.py:229](config/settings.py#L229), [canvasclient/crypto.py:20-41](canvasclient/crypto.py#L20-L41) |
| 2 | `DJANGO_SECRET_KEY` | `.env`, container environment | none; **falls back to a public default** | HMAC key for every proxy token and code; Django signing | [config/settings.py:52](config/settings.py#L52), [canvasclient/crypto.py:70-78](canvasclient/crypto.py#L70-L78) |
| 3 | Canvas developer-key secrets (three keys, one per tier) | `.env` **and** the database, copied from the environment on every container start | Fernet in the DB, plaintext in the environment | With the key ID: exchanges codes and **renews any stored refresh token** issued under that key | [registry/models.py:49-52](registry/models.py#L49-L52), [registry/models.py:109-115](registry/models.py#L109-L115), [seed_tiers.py:301-319](registry/management/commands/seed_tiers.py#L301-L319), [docker-entrypoint.sh:33](docker-entrypoint.sh#L33) |
| 4 | Canvas access token, one per user per app | `oauth_canvasgrant` table | Fernet | Acts in Canvas **as that user**, within the key's scopes, for about an hour | [oauth/models.py:127-129](oauth/models.py#L127-L129), [oauth/models.py:231-233](oauth/models.py#L231-L233) |
| 5 | Canvas refresh token, one per user per app | `oauth_canvasgrant` table | Fernet | With row 3, a fresh access token whenever wanted. Canvas refresh tokens don't expire; they stop working only when revoked | [oauth/models.py:128](oauth/models.py#L128), [oauth/models.py:267-284](oauth/models.py#L267-L284), [canvasclient/client.py:92-101](canvasclient/client.py#L92-L101) |
| 6 | Third-party API keys and secrets (external apps) | `registry_proxyapp` table | Fernet | Whatever the provider issued: billing, quota and any data behind that key | [registry/models.py:279-280](registry/models.py#L279-L280), [registry/models.py:428-434](registry/models.py#L428-L434), [gateway/views.py:492-505](gateway/views.py#L492-L505) |
| 7 | Dashboard sessions, staff sessions included | `django_session` table (the default DB backend; no `SESSION_ENGINE` is set) | **none**: the row key *is* the cookie value | Takes over any signed-in session, including a staff reviewer's | [config/settings.py:96](config/settings.py#L96) |
| 8 | Staff passwords | `accounts_user` table | Django password hasher | `/admin/`: every tier, app and grant | [config/urls.py:9](config/urls.py#L9), [accounts/models.py:5-9](accounts/models.py#L5-L9) |
| 9 | Postgres password | `.env`, container environment | none | The database, and so rows 3–8 | [docker-compose.yml:37](docker-compose.yml#L37), [docker-compose.yml:54](docker-compose.yml#L54) |
| 10 | Newly minted app client secret | session, until the next page render | none | That app's token endpoint | [registry/views.py:391-397](registry/views.py#L391-L397) |
| 11 | Proxy access and refresh tokens, codes | `oauth_proxytoken`, `oauth_authorizationcode` | HMAC-SHA256 digest only | Nothing, unless the attacker also has the live process | [oauth/models.py:371-374](oauth/models.py#L371-L374), [oauth/models.py:402-419](oauth/models.py#L402-L419) |
| 12 | App client secrets (at rest) | `registry_proxyapp` | Django password hasher | Nothing directly | [registry/models.py:498-522](registry/models.py#L498-L522) |

All of the high-value secrets are kept together. Rows 1, 2, 3 and 9 are
environment variables of the same process: the compose file loads one `.env`
into one container ([docker-compose.yml:32-37](docker-compose.yml#L32-L37)).
Rows 3–6 are encrypted with row 1, and the process that holds row 1 also
decrypts them on every request
([gateway/views.py:371](gateway/views.py#L371), [oauth/models.py:286-290](oauth/models.py#L286-L290)).
Fernet protects a stolen backup. It does nothing against an attacker who is
running code inside the app.

### What a stolen Canvas token can do

Canvas tokens are **delegated**. Each carries the Canvas permissions of the
person who authorized it, limited to the developer key's scopes. The scopes
alone don't set the blast radius. What matters is the scopes combined with the
most privileged person who has ever clicked *Authorize*.

| Tier | Scopes | Worst case if a teacher or admin has authorized an app on it |
|---|---|---|
| `auth_only` | 1: own profile ([seed_tiers.py:238-240](registry/management/commands/seed_tiers.py#L238-L240)) | Name, avatar, login ID, primary email |
| `read_only` | 145 ([seed_tiers.py:48-195](registry/management/commands/seed_tiers.py#L48-L195)) | Everything a user can read in their courses: rosters, enrollments, sections, files and file contents (through the download routes), pages, modules, calendars |
| `read_write` | 159 ([seed_tiers.py:198-213](registry/management/commands/seed_tiers.py#L198-L213)) | All of the above, plus **grade changes** (`PUT …/submissions/:user_id`, line 209), **course deletion** (`DELETE /courses/:id`, line 205), assignment create/edit/delete, and **account-level course creation** (`POST /accounts/:account_id/courses`, line 203) |

The proxy can also hand out tokens that are wider than any of these.

- **Unscoped keys.** If a tier's `enforces_scopes` is off, the proxy sends
  Canvas no scope list at all
  ([oauth/views.py:274](oauth/views.py#L274)). If the Canvas key itself has
  *Enforce Scopes* off, each token carries **everything the user can do in
  Canvas**. The setup notes above suggest leaving the `full` tier's key
  unscoped. Doing so makes every grant on that tier a full-account credential.
- **Masquerade.** `allow_masquerade` lets `as_user_id=` through
  ([gateway/views.py:485-486](gateway/views.py#L485-L486),
  [registry/models.py:81-85](registry/models.py#L81-L85)). If it is on for a
  tier where an account admin has authorized an app, that admin's stored token
  can act as *any user in the account*.
- **Empty rules mean no rules.** An empty `allowed_methods` or `path_rules`
  list allows everything
  ([registry/models.py:166-172](registry/models.py#L166-L172)). Anyone who can
  edit a tier in the admin can remove the proxy-side gate entirely. Canvas's
  scope enforcement is then the only check left.

Personal tokens add one more exposure. They are bearer tokens that live for up
to 7 days and go into users' scripts and shell history
([config/settings.py:246](config/settings.py#L246),
[oauth/personal.py:308-313](oauth/personal.py#L308-L313)). Whoever holds one
can use it, from anywhere, until it expires or is revoked.

### If the proxy is compromised

Scenarios are listed from most to least damaging.

**1. Code execution in the app container** (a vulnerable dependency, a
malicious package, access to the Docker host, a leaked image along with its
environment). The attacker has every secret in the table.

- They decrypt every `CanvasGrant`. They then call the Canvas token endpoint
  with each tier's key ID and secret and each stored refresh token
  ([canvasclient/client.py:92-101](canvasclient/client.py#L92-L101)). The
  result is a fresh access token for **every user with a live grant**, and they
  can repeat it whenever they like. These tokens are ordinary Canvas tokens
  that never pass through the proxy again. The proxy's tier rules, rate limit,
  audit log and suspend button don't apply to them.
- Every third-party API key registered by an external app is exposed.
- Every tier's developer key lists this host as its only redirect URI. The
  attacker controls the consent screen and the callback, so new authorizations
  go to them. To users the flow looks like the trusted institutional proxy,
  because it is. That makes it an effective phishing step for collecting more
  tokens.
- The audit log is in the same database
  ([gateway/models.py:4-37](gateway/models.py#L4-L37)) and can be edited or
  deleted. Canvas's own logs are the only record the attacker cannot rewrite.

**2. Database disclosure only** (a backup, a snapshot, SQL injection, an
exposed Postgres). On its own, the Fernet ciphertext is safe. Several things in
the database are not:

- **Live sessions.** Each `django_session.session_key` is a working cookie. An
  unexpired staff session gives full use of `/admin/`. See scenario 4 for what
  that allows.
- **The key may be guessable.** With `DEBUG` on and no `TOKEN_ENCRYPTION_KEY`
  set, the Fernet key is derived from `SECRET_KEY`
  ([canvasclient/crypto.py:29-32](canvasclient/crypto.py#L29-L32)).
  `SECRET_KEY` silently defaults to a string published in this repository
  ([config/settings.py:52](config/settings.py#L52)). In that configuration a
  database dump decrypts to every Canvas token and every developer-key secret.
- **Personal data.** Canvas user IDs, names, emails and login IDs. Also up to
  90 days of request logs: who opened which course, file or submission, and
  from which IP
  ([gateway/models.py:19-26](gateway/models.py#L19-L26),
  [config/settings.py:252](config/settings.py#L252)). For student records this
  is FERPA-relevant data in its own right.

**3. Environment leak only** (`.env` committed, `docker inspect`, CI output,
a `DEBUG=True` error page; see [.env.example:9-13](.env.example#L9-L13)). The
attacker has the developer-key secrets, the Fernet key and `SECRET_KEY`, but
none of the ciphertext. A developer-key secret can't produce a token without
an authorization code, and Canvas sends codes only to this proxy's callback. So
this leak is serious but not yet exploitable. It becomes fully exploitable with
a database copy (scenario 2), or with control of the proxy's DNS name or TLS
certificate. Rotate everything regardless.

**4. Staff account compromise.** Staff sign in to `/admin/` with a password.
There is no second factor and no lockout
([config/urls.py:9](config/urls.py#L9)). The admin hides the encrypted fields
([registry/admin.py:19](registry/admin.py#L19),
[oauth/admin.py:37](oauth/admin.py#L37)), so a staff member can't read stored
secrets. They can still:

- clear a tier's rules, so Canvas scopes are the only limit;
- turn on masquerade;
- approve any app, including an external one with anonymous access;
- approve `read_write` personal tokens for themselves;
- replace a tier's developer-key secret.

**5. Reverse proxy or `web` network compromise.** TLS ends at Nginx Proxy
Manager. From there the traffic is plain HTTP on the shared `web` network
([docker-compose.yml:43-45](docker-compose.yml#L43-L45)). Anyone on that
network can see bearer tokens, authorization codes, client secrets, personal
tokens and session cookies. Any container on `web` can also reach
`canvas-proxy:8000` directly and set its own `X-Forwarded-Proto`, which the
app trusts ([config/settings.py:215-216](config/settings.py#L215-L216),
[docker-compose.yml:42](docker-compose.yml#L42)).

**6. A malicious or compromised registered app.** It holds proxy tokens for
its own users, and in principle its reach is bounded by its tier's rules.
Weakness A below shows that bound can be bypassed.

### Weaknesses in the current code

**A. Path rules can be bypassed with `..` segments. Confirmed.** The tier
rules are matched against the raw request path
([gateway/views.py:295](gateway/views.py#L295)). `requests`/`urllib3` then
collapses dot-segments when it builds the upstream URL
([gateway/views.py:385-399](gateway/views.py#L385-L399)). Django has already
decoded `%2e%2e` to `..` by then, so the encoded form gets through even if
Nginx normalizes literal dots. Any rule built from a `*glob` scope compiles to
`.+` ([seed_tiers.py:39-40](registry/management/commands/seed_tiers.py#L39-L40)),
and `.+` matches `../..`. The `read_only` tier has three such scopes
([seed_tiers.py:113](registry/management/commands/seed_tiers.py#L113), 128,
137). The demonstration below used a `read_only` app with Canvas mocked out:

```
403 /api/graphql                                                      (denied, as intended)
200 /api/v1/courses/1/folders/by_path/../../../../../graphql          => https://<canvas>/api/graphql
200 /api/v1/courses/1/folders/by_path/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/graphql
                                                                      => https://<canvas>/api/graphql
200 /api/v1/courses/1/folders/by_path/../../../../accounts/1/users    => https://<canvas>/api/v1/accounts/1/users
```

Both of the tier's explicit denials (`^/api/graphql` and `^/api/v1/accounts`,
[seed_tiers.py:255-259](registry/management/commands/seed_tiers.py#L255-L259))
are bypassed. The user's real Canvas token goes upstream with the request.
Canvas's own scope enforcement on the developer key is now the only control.
Where a key is broader than its tier, the gap between the two is open. The
README endorses that setup ("one broadly-scoped key can still back a narrow
tier"). So is any key without enforced scopes. The fix is to reject any path
containing a `.` or `..` segment, after percent-decoding, before evaluating
the rules.

**B. `SECRET_KEY` has a public default and nothing refuses it**
([config/settings.py:52](config/settings.py#L52)). `TOKEN_ENCRYPTION_KEY` is
required outside `DEBUG`
([canvasclient/crypto.py:22-28](canvasclient/crypto.py#L22-L28)).
`DJANGO_SECRET_KEY` is not. A deployment that forgets to set it runs with a
signing and HMAC key published in this repository.

**C. The audit IP can be forged.** `_client_ip` trusts the **leftmost**
`X-Forwarded-For` entry
([gateway/views.py:644-650](gateway/views.py#L644-L650)). That entry is the
one the caller supplies, and Nginx appends its own entry after it. Any caller
can therefore choose the IP that appears in the audit log.

**D. The SSRF guard resolves the name twice.** `assert_safe_host` resolves the
hostname ([gateway/netguard.py:77](gateway/netguard.py#L77)), and `requests`
resolves it again when it connects
([gateway/views.py:196](gateway/views.py#L196),
[gateway/views.py:390](gateway/views.py#L390)). A DNS-rebinding name can pass
the check and then connect to a private address. HTTPS-only upstreams with
certificate verification limit this a great deal: an internal service won't
present a valid certificate for the attacker's hostname. The risk is low, but
the check is not the hard boundary the comment suggests.

**E. The rate limit fails open.** If the cache errors, every request is allowed
([gateway/ratelimit.py:23-30](gateway/ratelimit.py#L23-L30)). The anonymous
`/ext/public/` route depends on that limit as its only ceiling
([gateway/views.py:170-177](gateway/views.py#L170-L177)).

**F. Smaller OAuth issues.** `plain` PKCE is accepted
([oauth/views.py:39](oauth/views.py#L39),
[oauth/views.py:188-199](oauth/views.py#L188-L199)). At the token endpoint
`redirect_uri` is checked only if the client sends it
([oauth/views.py:490-496](oauth/views.py#L490-L496)). RFC 6749 §4.1.3 requires
it whenever the authorization request included it. In practice both are
covered by client authentication or S256 PKCE.

### If you suspect a compromise

Do these in order. The first step is the only one that doesn't depend on the
proxy behaving honestly.

1. **Turn off all three developer keys in Canvas** (Admin → Developer Keys →
   *Off*). This invalidates every token issued under them, including any the
   attacker minted with stolen refresh tokens. Revoking inside the proxy does
   not reach tokens the attacker already holds. Then issue new keys.
2. Rotate `TOKEN_ENCRYPTION_KEY`, `DJANGO_SECRET_KEY` and `POSTGRES_PASSWORD`.
   A new `SECRET_KEY` invalidates every proxy token (their digests no longer
   match) and every session.
3. Ask each external app's owner to rotate the third-party key they registered.
4. Investigate from Canvas's logs and developer-key usage, not from
   `RequestLog`: that table lives in the database the attacker could write to.

### Reducing the liability

- **Fix weakness A**, then require `DJANGO_SECRET_KEY` outside `DEBUG`
  (weakness B).
- **Never run an unscoped key.** Keep *Enforce Scopes* on for every tier, and
  keep `allow_masquerade` off. The tier's `enforces_scopes` flag must match the
  key, or Canvas, not the proxy, decides the scopes.
- **Give the `read_write` tier its own scrutiny.** Its tokens can change grades
  and delete courses. Keep personal-token approval on for it, and consider
  telling instructors and admins not to authorize apps on it with their main
  account.
- **Separate the secrets.** Supply the Fernet key and developer-key secrets
  from a secrets manager or Docker secrets instead of the shared `.env`, and
  keep the DB password away from the process that can decrypt. Drop the secrets
  from the environment once `seed_tiers` has copied them into the database.
- **Harden `/admin/`.** Restrict it by IP or VPN, or put SSO and MFA in front
  of it. A staff session is worth almost as much as the database.
- **Ship `RequestLog` off the host** as it is written, so a compromise can't
  erase its own trail.
- **Keep the `web` network to the reverse proxy alone**, or terminate TLS in
  the container.
- **Shorten exposure.** Lower `REFRESH_TOKEN_TTL` and `PERSONAL_TOKEN_MAX_TTL`,
  and run `prune_expired` daily, so fewer live Canvas grants are on hand to
  steal.
- **Keep no refresh tokens.** `CANVAS_KEEP_REFRESH_TOKENS=false` removes row 5
  from the table above: a stolen database then holds only access tokens that
  die within the hour. See [Keeping no refresh tokens](#keeping-no-refresh-tokens).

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

### Keeping no refresh tokens

With `CANVAS_KEEP_REFRESH_TOKENS=false` the proxy discards each Canvas refresh
token as soon as Canvas sends it. In consequence:

- no app is issued a refresh token, whatever its registration asked for, and
  the token endpoint refuses any issued earlier;
- every proxy token ends 5 minutes before the Canvas access token behind it,
  about 55 minutes after sign-in, after which the user signs in again;
- the personal-token page offers only that lifetime;
- the discovery document stops listing the `refresh_token` grant.

Canvas accepts a revocation only while the access token is valid, so
`prune_expired` revokes each such grant in those last 5 minutes. **Run it every
few minutes** in this mode, or users' Approved Integrations fill with entries
nothing can revoke.

Turning the setting off doesn't touch refresh tokens already stored. Then run,
once:

```bash
docker compose exec -T canvas-proxy python manage.py drop_refresh_tokens --dry-run
docker compose exec -T canvas-proxy python manage.py drop_refresh_tokens
```

It revokes grants whose access token has already lapsed (using the refresh
token one last time), and for the rest drops the refresh token and cuts their
live proxy tokens back to end before the access token.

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
