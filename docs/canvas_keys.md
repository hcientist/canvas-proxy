# Canvas developer keys

The proxy uses three Canvas developer keys, one for each access tier. This page
lists what to enter on each key in **Admin → Developer Keys → + Developer Key →
+ API Key**.

The scope lists below come from `registry/management/commands/seed_tiers.py`.
If you change a tier's `scopes` there or in the Django admin, change the key in
Canvas to match.

## Settings shared by all three keys

These are the fields on Canvas's *Enter Key Settings* form, in the order the
form shows them. Field names and descriptions follow Instructure's guide,
[How do I add a developer API key for an account?](https://community.instructure.com/en/en/kb/articles/661519-how-do-i-add-a-developer-api-key-for-an-account#enter_key_settings).

| # | Field | Value for this proxy |
|---|---|---|
| 1 | Key Name | A name that identifies the proxy and the tier, e.g. `Canvas Proxy (Auth only)`. Users see it on the Canvas consent screen and under *Approved Integrations*, where every app on the tier is listed under this one name. |
| 2 | Owner Email | The address of the person or team that runs the proxy. |
| 3 | Redirect URIs | `<PROXY_BASE_URL>/accounts/canvas/login/callback/` and nothing else. It must be `https`; Canvas won't save an `http` URI. |
| 5 | Linked Partner App | Leave blank. Canvas fills this in itself when the redirect URI matches a partner app; this proxy isn't one. |
| 6 | Vendor Code (LTI 2) | Leave blank. It applies only to LTI 2 tools. |
| 7 | Icon URL | The project icon; copy the URL from [Icon URL](#icon-url) below. Canvas shows it on the consent screen. |
| 8 | Notes | Optional. Suggested: which proxy deployment and tier the key is for, and where its secret is stored. |
| 9 | Test Cluster Only | Off for production. Turn it on only for a key used against your Canvas test environment. |
| 10 | Client Credentials Audience | Leave the default (Canvas). The proxy uses the authorization-code flow, not client credentials. |
| 11 | JWK URL | Leave blank. The proxy authenticates with the client secret, not a signed assertion. |
| 12 | Client Type | **Confidential** (the default). The proxy runs on a server and sends the client secret when it exchanges and refreshes tokens; it doesn't use PKCE. This can't be changed after the key is created. |
| 13 | Developer Key Expiration Date | Optional. When it passes, every token on the key stops working, so the whole tier stops. For `auth_only`, that includes sign-in to the proxy. If you set one, plan to rotate the key before then. |
| 14 | Enforce Scopes | On. Then select exactly the scopes listed for that tier below. On the `read_only` and `read_write` keys, also tick **Allow Include Parameters** (see those sections). |

(The guide's callout 4 is the error Canvas shows for an `http` redirect URI,
not a separate field.)

Canvas matches the redirect URI exactly, trailing slash included. Use the
multi-line *Redirect URIs* box, not the legacy single-value field. Dashboard
sign-in and app authorization both return to this one URI; the proxy tells the
two flows apart by the `state` value it issued.

After saving, Canvas shows the key's ID and its secret (under *Show Key*).
In the Developer Keys list, check that the key's state is **On**. The proxy
can't use a key that is off.

Put each key's ID and secret in `.env`, then run `seed_tiers` to load them:

| Tier | Environment variables |
|---|---|
| `auth_only` | `CANVAS_KEY_AUTH_ONLY_ID`, `CANVAS_KEY_AUTH_ONLY_SECRET` |
| `read_only` | `CANVAS_KEY_READ_ONLY_ID`, `CANVAS_KEY_READ_ONLY_SECRET` |
| `read_write` | `CANVAS_KEY_READ_WRITE_ID`, `CANVAS_KEY_READ_WRITE_SECRET` |

To confirm each key exists and accepts the redirect URI, run
`python manage.py check_canvas_keys`.

### Icon URL

Paste this into *Icon URL* on all three keys:

```text
https://raw.githubusercontent.com/hcientist/canvas-proxy/main/docs/canvas_proxy.png
```

GitHub serves this file from the public repository's `main` branch. The URL
stops working if the repository is made private or renamed, or if the file is
moved, renamed or deleted on `main`.

### Setting many scopes at once

Ticking 145 or more scope checkboxes by hand is slow and error-prone. The
userscript [`tools/canvas_key_scopes.user.js`](../tools/canvas_key_scopes.user.js)
adds a **Paste scopes** box to Canvas's own API key form, just above the scope
checkboxes, and ticks the boxes for you.

1. Install a userscript manager (Tampermonkey or Violentmonkey) and add the
   script. It runs on `*.instructure.com` and on any `canvas.<name>.edu`
   host. For any other host, add an `@match` line for it, as the script's
   header comment shows.
2. Open the key form as usual, either **+ Developer Key → + API Key** or
   editing an existing key. Fill in every field as described above, including
   *Enforce Scopes* and *Allow Include Parameters*.
3. Paste the tier's scopes into **Paste scopes**: one `url:GET|/api/v1/…` per
   line, or paste that tier's section of this page as-is (the scope tables'
   `\|` escapes are handled).
4. Click **Tick these scopes** and wait for it to finish; the box shows its
   progress. It ticks exactly the pasted scopes and unticks every other box.
   When it's done it lists any pasted scope that has no box in the form, which
   means your Canvas doesn't offer it (or Canvas has changed the form).
5. Review the boxes, then click the form's own **Save**. Nothing is saved
   until you do, so **Cancel** discards everything the script ticked.

The script only clicks boxes in the form, the same as you would, so the form
saves exactly what it shows. To reach every box, it types `url:` into the
form's *Search endpoints* box, which expands every scope group, then scrolls
through the list. It clears the search when it's done.

## How scopes and proxy rules fit together

Canvas checks the key's scopes. The proxy then applies the tier's own method
and path rules (`allowed_methods`, `path_rules`, `denied_patterns`) as a second
check. A request goes through only if both allow it.

For `read_only` and `read_write`, `seed_tiers` builds the path rules from the
tier's scopes (`scope_path_rules` in `seed_tiers.py`): one rule per scope, with
each `:param` matching one path segment and a `*glob` matching the rest of the
path. The proxy therefore allows exactly the routes the key does. A path with
no scope is refused by the proxy with a 403 and never reaches Canvas. `GET`
scopes also allow `HEAD`.

If you edit a tier's rules by hand in the admin and they allow a path the key's
scopes don't cover, the proxy passes the request on and Canvas refuses it with
a 401.

### File downloads

Canvas serves file contents from paths outside `/api`, such as
`/files/:id/download` and `/courses/:course_id/files/:id/download`. The proxy
mirrors these six download forms at the same paths on its own host, so an app
calls `<PROXY_BASE_URL>/files/9/download` with its proxy token, just as it
would call `/api/v1/…`. The same tier rules, token checks, rate limit, CORS and
audit log apply. No other path outside `/api` is proxied.

Canvas usually answers a download with a redirect to a signed storage URL.
The proxy passes that redirect to the app unchanged, and the app fetches the
file from storage directly. If Canvas instead redirects to another download
path on the Canvas host, the proxy rewrites it to the same path on the proxy,
so the app keeps going through the proxy with its token.

The proxy requests every one of the tier's scopes on each authorization. Canvas
rejects the authorization if any requested scope is missing from the key, so a
key must include all of its tier's scopes, not only some of them.

## `auth_only`: identity only

This tier proves who the user is and nothing more. It also has a second job:
`CANVAS_LOGIN_TIER` defaults to `auth_only`, so this key handles **dashboard
sign-in** and **sign-in for external (non-Canvas) apps**. Without a working
`auth_only` key, nobody can sign in to the proxy.

**Scopes (1):**

| Canvas group | Scope |
|---|---|
| Users | `url:GET\|/api/v1/users/:user_id/profile` |

**Proxy rules:**

- Methods: `GET`, `HEAD`
- Allowed path: `^/api/v1/users/self/profile/?$`, the signed-in user's own
  profile
- Denied: `/api/graphql`, `/api/v1/accounts/…`, `/api/v1/courses/…`

The path rule matches the single scope exactly. Other `users/self` endpoints,
such as `GET /api/v1/users/self`, are refused by the proxy with a 403 and
never reach Canvas. The scope would let a caller read another user's profile
by ID, but the proxy rule allows only `self`.

## `read_only`

Read access to the signed-in user's profile, courses, enrollments, sections and
avatars. No writes.

> **Canvas admin:** on this key, after turning on *Enforce Scopes*, also tick
> **Allow Include Parameters**. Without it, Canvas ignores `include[]`
> parameters on scoped requests, so apps don't get the related data (a course's
> teachers, an enrollment's user, and so on) they ask for.

**Scopes (6):**

| Canvas group | Scope |
|---|---|
| Courses | `url:GET\|/api/v1/courses` |
| Courses | `url:GET\|/api/v1/courses/:id` |
| Enrollments | `url:GET\|/api/v1/users/:user_id/enrollments` |
| Sections | `url:GET\|/api/v1/courses/:course_id/sections` |
| Users | `url:GET\|/api/v1/users/:user_id/avatars` |
| Users | `url:GET\|/api/v1/users/:user_id/profile` |

**Proxy rules:**

- Methods: `GET`, `HEAD`
- Allowed paths: one rule per scope, generated from the list above and the Dec
  2026 list below, including the six file download paths
- Denied: `/api/graphql`, `/api/v1/accounts/…`, `/api/v1/users/<id>/logins`

### New scopes requested Dec 2026

These scopes were requested for the `read_only` key in December 2026, apart
from four the key already had (listed above). Three of these are also on the
`read_write` key. They are all `GET`. They are in `READ_ONLY_SCOPES` in `seed_tiers.py`, and the tier's
path rules are generated from them.

The six file download scopes (`/files/:file_id/download` and the like) are
outside `/api`; see [File downloads](#file-downloads) for how the proxy serves
them.

The request didn't name scope groups. The Canvas group column is inferred
from the API each path belongs to, so check the names against the scope picker
in Canvas.

**Scopes (139):**

| Canvas group | Scope |
|---|---|
| Announcements | `url:GET\|/api/v1/announcements` |
| Appointment Groups | `url:GET\|/api/v1/appointment_groups` |
| Appointment Groups | `url:GET\|/api/v1/appointment_groups/:id` |
| Appointment Groups | `url:GET\|/api/v1/appointment_groups/:id/groups` |
| Appointment Groups | `url:GET\|/api/v1/appointment_groups/:id/users` |
| Appointment Groups | `url:GET\|/api/v1/appointment_groups/next_appointment` |
| Assignment Groups | `url:GET\|/api/v1/courses/:course_id/assignment_groups` |
| Assignment Groups | `url:GET\|/api/v1/courses/:course_id/assignment_groups/:assignment_group_id` |
| Assignment Groups | `url:GET\|/api/v1/courses/:course_id/assignment_groups/:assignment_group_id/assignments` |
| Assignments | `url:GET\|/api/v1/courses/:course_id/assignments` |
| Assignments | `url:GET\|/api/v1/courses/:course_id/assignments/:assignment_id/overrides` |
| Assignments | `url:GET\|/api/v1/courses/:course_id/assignments/:assignment_id/overrides/:id` |
| Assignments | `url:GET\|/api/v1/courses/:course_id/assignments/:assignment_id/users/:user_id/group_members` |
| Assignments | `url:GET\|/api/v1/courses/:course_id/assignments/:id` |
| Assignments | `url:GET\|/api/v1/courses/:course_id/assignments/overrides` |
| Assignments | `url:GET\|/api/v1/groups/:group_id/assignments/:assignment_id/override` |
| Assignments | `url:GET\|/api/v1/sections/:course_section_id/assignments/:assignment_id/override` |
| Assignments | `url:GET\|/api/v1/users/:user_id/courses/:course_id/assignments` |
| Calendar Events | `url:GET\|/api/v1/calendar_events` |
| Calendar Events | `url:GET\|/api/v1/calendar_events/:id` |
| Calendar Events | `url:GET\|/api/v1/courses/:course_id/calendar_events/timetable` |
| Calendar Events | `url:GET\|/api/v1/users/:user_id/calendar_events` |
| Conversations | `url:GET\|/api/v1/conversations` |
| Conversations | `url:GET\|/api/v1/conversations/:id` |
| Conversations | `url:GET\|/api/v1/conversations/batches` |
| Conversations | `url:GET\|/api/v1/conversations/unread_count` |
| Course Pace | `url:GET\|/api/v1/courses/:course_id/course_pacing/:id` |
| Courses | `url:GET\|/api/v1/courses/:course_id/activity_stream` |
| Courses | `url:GET\|/api/v1/courses/:course_id/activity_stream/summary` |
| Courses | `url:GET\|/api/v1/courses/:course_id/bulk_user_progress` |
| Courses | `url:GET\|/api/v1/courses/:course_id/content_share_users` |
| Courses | `url:GET\|/api/v1/courses/:course_id/course_copy/:id` |
| Courses | `url:GET\|/api/v1/courses/:course_id/effective_due_dates` |
| Courses | `url:GET\|/api/v1/courses/:course_id/permissions` |
| Courses | `url:GET\|/api/v1/courses/:course_id/recent_students` |
| Courses | `url:GET\|/api/v1/courses/:course_id/search_users` |
| Courses | `url:GET\|/api/v1/courses/:course_id/settings` |
| Courses | `url:GET\|/api/v1/courses/:course_id/student_view_student` |
| Courses | `url:GET\|/api/v1/courses/:course_id/students` |
| Courses | `url:GET\|/api/v1/courses/:course_id/todo` |
| Courses | `url:GET\|/api/v1/courses/:course_id/users` |
| Courses | `url:GET\|/api/v1/courses/:course_id/users/:id` |
| Courses | `url:GET\|/api/v1/courses/:course_id/users/:user_id/progress` |
| Courses | `url:GET\|/api/v1/users/:user_id/courses` |
| Enrollments | `url:GET\|/api/v1/courses/:course_id/enrollments` |
| Enrollments | `url:GET\|/api/v1/sections/:section_id/enrollments` |
| Enrollments | `url:GET\|/api/v1/temporary_enrollment_status` |
| Enrollments | `url:GET\|/api/v1/users/:user_id/temporary_enrollment_status` |
| Favorites | `url:GET\|/api/v1/users/self/favorites/courses` |
| Files | `url:GET\|/api/v1/courses/:course_id/content_licenses` |
| Files | `url:GET\|/api/v1/courses/:course_id/files` |
| Files | `url:GET\|/api/v1/courses/:course_id/files/:id` |
| Files | `url:GET\|/api/v1/courses/:course_id/files/file_ref/:migration_id` |
| Files | `url:GET\|/api/v1/courses/:course_id/files/quota` |
| Files | `url:GET\|/api/v1/courses/:course_id/folders` |
| Files | `url:GET\|/api/v1/courses/:course_id/folders/:id` |
| Files | `url:GET\|/api/v1/courses/:course_id/folders/by_path` |
| Files | `url:GET\|/api/v1/courses/:course_id/folders/by_path/*full_path` |
| Files | `url:GET\|/api/v1/courses/:course_id/folders/media` |
| Files | `url:GET\|/api/v1/files/:id` |
| Files | `url:GET\|/api/v1/files/:id/icon_metadata` |
| Files | `url:GET\|/api/v1/files/:id/public_url` |
| Files | `url:GET\|/api/v1/folders/:folder_id/files` |
| Files | `url:GET\|/api/v1/folders/:folder_id/folders` |
| Files | `url:GET\|/api/v1/folders/:id` |
| Files | `url:GET\|/api/v1/groups/:group_id/content_licenses` |
| Files | `url:GET\|/api/v1/groups/:group_id/files` |
| Files | `url:GET\|/api/v1/groups/:group_id/files/:id` |
| Files | `url:GET\|/api/v1/groups/:group_id/files/quota` |
| Files | `url:GET\|/api/v1/groups/:group_id/folders` |
| Files | `url:GET\|/api/v1/groups/:group_id/folders/:id` |
| Files | `url:GET\|/api/v1/groups/:group_id/folders/by_path` |
| Files | `url:GET\|/api/v1/groups/:group_id/folders/by_path/*full_path` |
| Files | `url:GET\|/api/v1/groups/:group_id/folders/media` |
| Files | `url:GET\|/api/v1/users/:user_id/content_licenses` |
| Files | `url:GET\|/api/v1/users/:user_id/files` |
| Files | `url:GET\|/api/v1/users/:user_id/files/:id` |
| Files | `url:GET\|/api/v1/users/:user_id/files/quota` |
| Files | `url:GET\|/api/v1/users/:user_id/folders` |
| Files | `url:GET\|/api/v1/users/:user_id/folders/:id` |
| Files | `url:GET\|/api/v1/users/:user_id/folders/by_path` |
| Files | `url:GET\|/api/v1/users/:user_id/folders/by_path/*full_path` |
| Files | `url:GET\|/assessment_questions/:assessment_question_id/files/:file_id/download` |
| Files | `url:GET\|/assignments/:assignment_id/files/:id/download` |
| Files | `url:GET\|/courses/:course_id/files/:file_id/download` |
| Files | `url:GET\|/files/:file_id/download` |
| Files | `url:GET\|/groups/:group_id/files/:file_id/download` |
| Files | `url:GET\|/users/:user_id/files/:file_id/download` |
| Grading Periods | `url:GET\|/api/v1/courses/:course_id/grading_periods` |
| Grading Periods | `url:GET\|/api/v1/courses/:course_id/grading_periods/:id` |
| Media Objects | `url:GET\|/api/v1/courses/:course_id/media_attachments` |
| Media Objects | `url:GET\|/api/v1/courses/:course_id/media_objects` |
| Media Objects | `url:GET\|/api/v1/groups/:group_id/media_attachments` |
| Media Objects | `url:GET\|/api/v1/groups/:group_id/media_objects` |
| Media Objects | `url:GET\|/api/v1/media_attachments` |
| Media Objects | `url:GET\|/api/v1/media_attachments/:attachment_id/media_tracks` |
| Media Objects | `url:GET\|/api/v1/media_objects` |
| Media Objects | `url:GET\|/api/v1/media_objects/:media_object_id/media_tracks` |
| Modules | `url:GET\|/api/v1/courses/:course_id/module_item_sequence` |
| Modules | `url:GET\|/api/v1/courses/:course_id/modules` |
| Modules | `url:GET\|/api/v1/courses/:course_id/modules/:context_module_id/assignment_overrides` |
| Modules | `url:GET\|/api/v1/courses/:course_id/modules/:id` |
| Modules | `url:GET\|/api/v1/courses/:course_id/modules/:module_id/items` |
| Modules | `url:GET\|/api/v1/courses/:course_id/modules/:module_id/items/:id` |
| Notification Preferences | `url:GET\|/api/v1/users/:user_id/communication_channels/:communication_channel_id/notification_preference_categories` |
| Notification Preferences | `url:GET\|/api/v1/users/:user_id/communication_channels/:communication_channel_id/notification_preferences` |
| Notification Preferences | `url:GET\|/api/v1/users/:user_id/communication_channels/:communication_channel_id/notification_preferences/:notification` |
| Notification Preferences | `url:GET\|/api/v1/users/:user_id/communication_channels/:type/:address/notification_preferences` |
| Notification Preferences | `url:GET\|/api/v1/users/:user_id/communication_channels/:type/:address/notification_preferences/:notification` |
| Pages | `url:GET\|/api/v1/courses/:course_id/front_page` |
| Pages | `url:GET\|/api/v1/courses/:course_id/pages` |
| Pages | `url:GET\|/api/v1/courses/:course_id/pages/:url_or_id` |
| Pages | `url:GET\|/api/v1/courses/:course_id/pages/:url_or_id/revisions` |
| Pages | `url:GET\|/api/v1/courses/:course_id/pages/:url_or_id/revisions/:revision_id` |
| Pages | `url:GET\|/api/v1/courses/:course_id/pages/:url_or_id/revisions/latest` |
| Pages | `url:GET\|/api/v1/groups/:group_id/front_page` |
| Pages | `url:GET\|/api/v1/groups/:group_id/pages` |
| Pages | `url:GET\|/api/v1/groups/:group_id/pages/:url_or_id` |
| Pages | `url:GET\|/api/v1/groups/:group_id/pages/:url_or_id/revisions` |
| Pages | `url:GET\|/api/v1/groups/:group_id/pages/:url_or_id/revisions/:revision_id` |
| Pages | `url:GET\|/api/v1/groups/:group_id/pages/:url_or_id/revisions/latest` |
| Planner | `url:GET\|/api/v1/planner/items` |
| Planner | `url:GET\|/api/v1/planner/overrides` |
| Planner | `url:GET\|/api/v1/planner/overrides/:id` |
| Planner | `url:GET\|/api/v1/planner_notes` |
| Planner | `url:GET\|/api/v1/planner_notes/:id` |
| Planner | `url:GET\|/api/v1/users/:user_id/planner/items` |
| Rubrics | `url:GET\|/api/v1/courses/:course_id/rubrics` |
| Rubrics | `url:GET\|/api/v1/courses/:course_id/rubrics/:id` |
| Rubrics | `url:GET\|/api/v1/courses/:course_id/rubrics/:id/used_locations` |
| Rubrics | `url:GET\|/api/v1/courses/:course_id/rubrics/upload/:id` |
| Rubrics | `url:GET\|/api/v1/rubrics/upload_template` |
| Sections | `url:GET\|/api/v1/courses/:course_id/sections/:id` |
| Sections | `url:GET\|/api/v1/sections/:id` |
| Sections | `url:GET\|/api/v1/sections/:id/users` |
| Tabs | `url:GET\|/api/v1/courses/:course_id/tabs` |
| Tabs | `url:GET\|/api/v1/groups/:group_id/tabs` |
| Tabs | `url:GET\|/api/v1/users/:user_id/tabs` |
| Users | `url:GET\|/api/v1/users/:id` |

## `read_write`

Read and write access to courses, assignments and enrollments, including
creating courses at the account level.

> **Canvas admin:** on this key, after turning on *Enforce Scopes*, also tick
> **Allow Include Parameters**, as for the `read_only` key.

**Scopes (159):** every `read_only` scope (the 6 original scopes plus the 139
requested in Dec 2026, 145 in all), plus these 14. In `seed_tiers.py` the list
is built as `READ_ONLY_SCOPES + [...]`, so adding a scope to `read_only` adds it
here too.

| Canvas group | Scope |
|---|---|
| Enrollments | `url:GET\|/api/v1/accounts/:account_id/enrollments/:id` |
| Courses | `url:PUT\|/api/v1/courses/:id` |
| Courses | `url:DELETE\|/api/v1/courses/:id` |
| Courses | `url:POST\|/api/v1/accounts/:account_id/courses` |
| Courses | `url:GET\|/api/v1/accounts/:account_id/courses/:id` |
| Assignments | `url:POST\|/api/v1/courses/:course_id/assignments` |
| Assignments | `url:PUT\|/api/v1/courses/:course_id/assignments/:id` |
| Assignments | `url:DELETE\|/api/v1/courses/:course_id/assignments/:id` |
| Submissions | `url:GET\|/api/v1/courses/:course_id/assignments/:assignment_id/submissions` |
| Submissions | `url:GET\|/api/v1/courses/:course_id/assignments/:assignment_id/submissions/:user_id` |
| Submissions | `url:PUT\|/api/v1/courses/:course_id/assignments/:assignment_id/submissions/:user_id` |
| Group Categories | `url:GET\|/api/v1/group_categories/:group_category_id` |
| Group Categories | `url:GET\|/api/v1/group_categories/:group_category_id/groups` |
| Groups | `url:GET\|/api/v1/groups/:group_id/users` |

**Proxy rules:**

- Methods: `GET`, `HEAD`, `POST`, `PUT`, `DELETE`, each only where a scope
  grants it. `PATCH` is in the tier's `allowed_methods`, but no scope uses it,
  so nothing allows it.
- Allowed paths: one rule per scope, generated from `READ_WRITE_SCOPES`, which
  includes the file download paths it inherits from `read_only`
- Denied: `/api/graphql`, `/api/v1/users/<id>/logins`, any `…/sis_imports`

For example, `PUT /api/v1/courses/1` is allowed because the key has
`url:PUT|/api/v1/courses/:id`. `PUT /api/v1/courses/1/modules/3` is refused by
the proxy, because the key has no scope for it.

## Applying rule changes to an existing deployment

`seed_tiers` writes path rules only when it creates a tier, so your admin edits
survive a re-run. After changing the defaults in `seed_tiers.py`, update a tier
that already exists in one of two ways:

- Edit it in the Django admin under **Registry → Access tiers**.
- Run `python manage.py seed_tiers --reset-rules`. This resets **all three**
  tiers to the defaults and overwrites any edits you made in the admin.
