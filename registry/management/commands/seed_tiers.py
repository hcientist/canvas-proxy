"""Create or update the three access tiers, one per Canvas developer key.

Credentials are read from the environment so secrets never sit in the repo:

    CANVAS_KEY_AUTH_ONLY_ID  / CANVAS_KEY_AUTH_ONLY_SECRET
    CANVAS_KEY_READ_ONLY_ID  / CANVAS_KEY_READ_ONLY_SECRET
    CANVAS_KEY_READ_WRITE_ID / CANVAS_KEY_READ_WRITE_SECRET

Re-running is safe: path rules and scopes are only written when the tier is
first created, so local edits survive. Pass --reset-rules to overwrite them.
"""

import os
import re

from django.core.management.base import BaseCommand

from registry.models import AccessTier

WRITE_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]


def scope_path_rules(scopes):
    """Proxy path rules that allow exactly the routes `scopes` grant.

    `url:GET|/api/v1/courses/:course_id/files` becomes a rule allowing GET and
    HEAD on ^/api/v1/courses/[^/]+/files/?$. A `:param` matches one path
    segment and a `*glob` matches the rest of the path, as in Canvas's own
    routes. Keeping the rules derived means the proxy never lets through a
    path the key would refuse, and never refuses one it would allow.
    """
    rules = []
    for scope in scopes:
        method, _, route = scope.removeprefix("url:").partition("|")
        segments = []
        for segment in route.strip("/").split("/"):
            if segment.startswith(":"):
                segments.append(r"[^/]+")
            elif segment.startswith("*"):
                segments.append(r".+")
            else:
                segments.append(re.escape(segment))
        methods = [method, "HEAD"] if method == "GET" else [method]
        rules.append({"methods": methods, "pattern": "^/" + "/".join(segments) + "/?$"})
    return rules

# The read_only key's scopes. read_write carries all of these plus its own.
READ_ONLY_SCOPES = [
    "url:GET|/api/v1/courses",
    "url:GET|/api/v1/courses/:id",
    "url:GET|/api/v1/users/:user_id/enrollments",
    "url:GET|/api/v1/courses/:course_id/sections",
    "url:GET|/api/v1/users/:user_id/avatars",
    "url:GET|/api/v1/users/:user_id/profile",
    # Requested Dec 2026; see docs/canvas_keys.md.
    "url:GET|/api/v1/announcements",
    "url:GET|/api/v1/appointment_groups",
    "url:GET|/api/v1/appointment_groups/:id",
    "url:GET|/api/v1/appointment_groups/:id/groups",
    "url:GET|/api/v1/appointment_groups/:id/users",
    "url:GET|/api/v1/appointment_groups/next_appointment",
    "url:GET|/api/v1/courses/:course_id/assignment_groups",
    "url:GET|/api/v1/courses/:course_id/assignment_groups/:assignment_group_id",
    "url:GET|/api/v1/courses/:course_id/assignment_groups/:assignment_group_id/assignments",
    "url:GET|/api/v1/courses/:course_id/assignments",
    "url:GET|/api/v1/courses/:course_id/assignments/:assignment_id/overrides",
    "url:GET|/api/v1/courses/:course_id/assignments/:assignment_id/overrides/:id",
    "url:GET|/api/v1/courses/:course_id/assignments/:assignment_id/users/:user_id/group_members",
    "url:GET|/api/v1/courses/:course_id/assignments/:id",
    "url:GET|/api/v1/courses/:course_id/assignments/overrides",
    "url:GET|/api/v1/groups/:group_id/assignments/:assignment_id/override",
    "url:GET|/api/v1/sections/:course_section_id/assignments/:assignment_id/override",
    "url:GET|/api/v1/users/:user_id/courses/:course_id/assignments",
    "url:GET|/api/v1/calendar_events",
    "url:GET|/api/v1/calendar_events/:id",
    "url:GET|/api/v1/courses/:course_id/calendar_events/timetable",
    "url:GET|/api/v1/users/:user_id/calendar_events",
    "url:GET|/api/v1/conversations",
    "url:GET|/api/v1/conversations/:id",
    "url:GET|/api/v1/conversations/batches",
    "url:GET|/api/v1/conversations/unread_count",
    "url:GET|/api/v1/courses/:course_id/course_pacing/:id",
    "url:GET|/api/v1/courses/:course_id/activity_stream",
    "url:GET|/api/v1/courses/:course_id/activity_stream/summary",
    "url:GET|/api/v1/courses/:course_id/bulk_user_progress",
    "url:GET|/api/v1/courses/:course_id/content_share_users",
    "url:GET|/api/v1/courses/:course_id/course_copy/:id",
    "url:GET|/api/v1/courses/:course_id/effective_due_dates",
    "url:GET|/api/v1/courses/:course_id/permissions",
    "url:GET|/api/v1/courses/:course_id/recent_students",
    "url:GET|/api/v1/courses/:course_id/search_users",
    "url:GET|/api/v1/courses/:course_id/settings",
    "url:GET|/api/v1/courses/:course_id/student_view_student",
    "url:GET|/api/v1/courses/:course_id/students",
    "url:GET|/api/v1/courses/:course_id/todo",
    "url:GET|/api/v1/courses/:course_id/users",
    "url:GET|/api/v1/courses/:course_id/users/:id",
    "url:GET|/api/v1/courses/:course_id/users/:user_id/progress",
    "url:GET|/api/v1/users/:user_id/courses",
    "url:GET|/api/v1/courses/:course_id/enrollments",
    "url:GET|/api/v1/sections/:section_id/enrollments",
    "url:GET|/api/v1/temporary_enrollment_status",
    "url:GET|/api/v1/users/:user_id/temporary_enrollment_status",
    "url:GET|/api/v1/users/self/favorites/courses",
    "url:GET|/api/v1/courses/:course_id/content_licenses",
    "url:GET|/api/v1/courses/:course_id/files",
    "url:GET|/api/v1/courses/:course_id/files/:id",
    "url:GET|/api/v1/courses/:course_id/files/file_ref/:migration_id",
    "url:GET|/api/v1/courses/:course_id/files/quota",
    "url:GET|/api/v1/courses/:course_id/folders",
    "url:GET|/api/v1/courses/:course_id/folders/:id",
    "url:GET|/api/v1/courses/:course_id/folders/by_path",
    "url:GET|/api/v1/courses/:course_id/folders/by_path/*full_path",
    "url:GET|/api/v1/courses/:course_id/folders/media",
    "url:GET|/api/v1/files/:id",
    "url:GET|/api/v1/files/:id/icon_metadata",
    "url:GET|/api/v1/files/:id/public_url",
    "url:GET|/api/v1/folders/:folder_id/files",
    "url:GET|/api/v1/folders/:folder_id/folders",
    "url:GET|/api/v1/folders/:id",
    "url:GET|/api/v1/groups/:group_id/content_licenses",
    "url:GET|/api/v1/groups/:group_id/files",
    "url:GET|/api/v1/groups/:group_id/files/:id",
    "url:GET|/api/v1/groups/:group_id/files/quota",
    "url:GET|/api/v1/groups/:group_id/folders",
    "url:GET|/api/v1/groups/:group_id/folders/:id",
    "url:GET|/api/v1/groups/:group_id/folders/by_path",
    "url:GET|/api/v1/groups/:group_id/folders/by_path/*full_path",
    "url:GET|/api/v1/groups/:group_id/folders/media",
    "url:GET|/api/v1/users/:user_id/content_licenses",
    "url:GET|/api/v1/users/:user_id/files",
    "url:GET|/api/v1/users/:user_id/files/:id",
    "url:GET|/api/v1/users/:user_id/files/quota",
    "url:GET|/api/v1/users/:user_id/folders",
    "url:GET|/api/v1/users/:user_id/folders/:id",
    "url:GET|/api/v1/users/:user_id/folders/by_path",
    "url:GET|/api/v1/users/:user_id/folders/by_path/*full_path",
    "url:GET|/assessment_questions/:assessment_question_id/files/:file_id/download",
    "url:GET|/assignments/:assignment_id/files/:id/download",
    "url:GET|/courses/:course_id/files/:file_id/download",
    "url:GET|/files/:file_id/download",
    "url:GET|/groups/:group_id/files/:file_id/download",
    "url:GET|/users/:user_id/files/:file_id/download",
    "url:GET|/api/v1/courses/:course_id/grading_periods",
    "url:GET|/api/v1/courses/:course_id/grading_periods/:id",
    "url:GET|/api/v1/courses/:course_id/media_attachments",
    "url:GET|/api/v1/courses/:course_id/media_objects",
    "url:GET|/api/v1/groups/:group_id/media_attachments",
    "url:GET|/api/v1/groups/:group_id/media_objects",
    "url:GET|/api/v1/media_attachments",
    "url:GET|/api/v1/media_attachments/:attachment_id/media_tracks",
    "url:GET|/api/v1/media_objects",
    "url:GET|/api/v1/media_objects/:media_object_id/media_tracks",
    "url:GET|/api/v1/courses/:course_id/module_item_sequence",
    "url:GET|/api/v1/courses/:course_id/modules",
    "url:GET|/api/v1/courses/:course_id/modules/:context_module_id/assignment_overrides",
    "url:GET|/api/v1/courses/:course_id/modules/:id",
    "url:GET|/api/v1/courses/:course_id/modules/:module_id/items",
    "url:GET|/api/v1/courses/:course_id/modules/:module_id/items/:id",
    "url:GET|/api/v1/users/:user_id/communication_channels/:communication_channel_id/notification_preference_categories",
    "url:GET|/api/v1/users/:user_id/communication_channels/:communication_channel_id/notification_preferences",
    "url:GET|/api/v1/users/:user_id/communication_channels/:communication_channel_id/notification_preferences/:notification",
    "url:GET|/api/v1/users/:user_id/communication_channels/:type/:address/notification_preferences",
    "url:GET|/api/v1/users/:user_id/communication_channels/:type/:address/notification_preferences/:notification",
    "url:GET|/api/v1/courses/:course_id/front_page",
    "url:GET|/api/v1/courses/:course_id/pages",
    "url:GET|/api/v1/courses/:course_id/pages/:url_or_id",
    "url:GET|/api/v1/courses/:course_id/pages/:url_or_id/revisions",
    "url:GET|/api/v1/courses/:course_id/pages/:url_or_id/revisions/:revision_id",
    "url:GET|/api/v1/courses/:course_id/pages/:url_or_id/revisions/latest",
    "url:GET|/api/v1/groups/:group_id/front_page",
    "url:GET|/api/v1/groups/:group_id/pages",
    "url:GET|/api/v1/groups/:group_id/pages/:url_or_id",
    "url:GET|/api/v1/groups/:group_id/pages/:url_or_id/revisions",
    "url:GET|/api/v1/groups/:group_id/pages/:url_or_id/revisions/:revision_id",
    "url:GET|/api/v1/groups/:group_id/pages/:url_or_id/revisions/latest",
    "url:GET|/api/v1/planner/items",
    "url:GET|/api/v1/planner/overrides",
    "url:GET|/api/v1/planner/overrides/:id",
    "url:GET|/api/v1/planner_notes",
    "url:GET|/api/v1/planner_notes/:id",
    "url:GET|/api/v1/users/:user_id/planner/items",
    "url:GET|/api/v1/courses/:course_id/rubrics",
    "url:GET|/api/v1/courses/:course_id/rubrics/:id",
    "url:GET|/api/v1/courses/:course_id/rubrics/:id/used_locations",
    "url:GET|/api/v1/courses/:course_id/rubrics/upload/:id",
    "url:GET|/api/v1/rubrics/upload_template",
    "url:GET|/api/v1/courses/:course_id/sections/:id",
    "url:GET|/api/v1/sections/:id",
    "url:GET|/api/v1/sections/:id/users",
    "url:GET|/api/v1/courses/:course_id/tabs",
    "url:GET|/api/v1/groups/:group_id/tabs",
    "url:GET|/api/v1/users/:user_id/tabs",
    "url:GET|/api/v1/users/:id",
]

# read_write carries everything read_only has, plus the scopes only it needs.
READ_WRITE_SCOPES = READ_ONLY_SCOPES + [
    "url:GET|/api/v1/accounts/:account_id/enrollments/:id",
    "url:POST|/api/v1/courses/:course_id/assignments",
    "url:PUT|/api/v1/courses/:course_id/assignments/:id",
    "url:DELETE|/api/v1/courses/:course_id/assignments/:id",
    "url:POST|/api/v1/accounts/:account_id/courses",
    "url:PUT|/api/v1/courses/:id",
    "url:DELETE|/api/v1/courses/:id",
    "url:GET|/api/v1/accounts/:account_id/courses/:id",
    "url:GET|/api/v1/courses/:course_id/assignments/:assignment_id/submissions",
    "url:GET|/api/v1/courses/:course_id/assignments/:assignment_id/submissions/:user_id",
    "url:PUT|/api/v1/courses/:course_id/assignments/:assignment_id/submissions/:user_id",
    "url:GET|/api/v1/group_categories/:group_category_id",
    "url:GET|/api/v1/group_categories/:group_category_id/groups",
    "url:GET|/api/v1/groups/:group_id/users",
]

# The `pattern` values are regexes matched against the upstream path, e.g.
# "/api/v1/courses/123/assignments".
TIERS = [
    {
        "slug": "auth_only",
        "name": "Auth only",
        "sort_order": 10,
        "description": (
            "Identity only: the signed-in user's profile. "
            "No course data, no writes."
        ),
        "allowed_methods": ["GET", "HEAD"],
        # Matches the key's one scope (url:GET|/api/v1/users/:user_id/profile),
        # held to the caller's own profile. Anything wider would pass here and
        # then be refused by Canvas.
        "path_rules": [
            {"methods": ["GET", "HEAD"], "pattern": r"^/api/v1/users/self/profile/?$"},
        ],
        "denied_patterns": [
            r"^/api/graphql",
            r"^/api/v1/accounts(/|$)",
            r"^/api/v1/courses(/|$)",
        ],
        "scopes": [
            "url:GET|/api/v1/users/:user_id/profile",
        ],
        "allow_masquerade": False,
    },
    {
        "slug": "read_only",
        "name": "Read-only",
        "sort_order": 20,
        "description": (
            "Read access to the signed-in user's profile, courses, "
            "favorite courses, enrollments, sections and avatars. "
            "No writes of any kind."
        ),
        "allowed_methods": ["GET", "HEAD"],
        # One rule per scope, so the proxy and the key agree on every path.
        "path_rules": scope_path_rules(READ_ONLY_SCOPES),
        "denied_patterns": [
            r"^/api/graphql",
            r"^/api/v1/accounts(/|$)",
            r"^/api/v1/users/\d+/logins",
        ],
        "scopes": list(READ_ONLY_SCOPES),
        "allow_masquerade": False,
    },
    {
        "slug": "read_write",
        "name": "Read/write",
        "sort_order": 30,
        "description": (
            "Read and write access to courses, assignments, and enrolments. "
            "Includes account-level course creation."
        ),
        "allowed_methods": WRITE_METHODS,
        # One rule per scope, so the proxy and the key agree on every path.
        "path_rules": scope_path_rules(READ_WRITE_SCOPES),
        "denied_patterns": [
            r"^/api/graphql",
            r"^/api/v1/users/\d+/logins",
            r"^/api/v1/.*/sis_imports",
        ],
        "scopes": list(READ_WRITE_SCOPES),
        "allow_masquerade": False,
    },
]


class Command(BaseCommand):
    help = "Create or update the access tiers backing the three Canvas developer keys."

    def add_arguments(self, parser):
        parser.add_argument(
            "--reset-rules",
            action="store_true",
            help="Overwrite scopes and path rules on tiers that already exist.",
        )

    def handle(self, *args, **options):
        verbose = options["verbosity"] > 0
        for spec in TIERS:
            spec = dict(spec)
            slug = spec.pop("slug")
            env_prefix = f"CANVAS_KEY_{slug.upper()}"
            client_id = os.environ.get(f"{env_prefix}_ID", "")
            client_secret = os.environ.get(f"{env_prefix}_SECRET", "")

            tier, created = AccessTier.objects.get_or_create(
                slug=slug, defaults={"name": spec["name"]}
            )

            if created or options["reset_rules"]:
                for field, value in spec.items():
                    setattr(tier, field, value)
            else:
                # Keep operator edits; only refresh the prose.
                tier.name = spec["name"]
                tier.description = spec["description"]

            if client_id:
                tier.canvas_client_id = client_id
            if client_secret:
                tier.canvas_client_secret = client_secret
            tier.save()

            if verbose:
                state = "created" if created else "updated"
                creds = "credentials set" if tier.is_configured else "NO CREDENTIALS"
                style = self.style.SUCCESS if tier.is_configured else self.style.WARNING
                self.stdout.write(style(f"{slug}: {state}, {creds}"))

        if verbose:
            self.stdout.write("")
            self.stdout.write(
                "Each developer key in Canvas must list this redirect URI:\n"
                "  <PROXY_BASE_URL>/accounts/canvas/login/callback/"
            )
