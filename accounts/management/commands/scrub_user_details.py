"""Blank the Canvas-sourced user details already stored, after turning
CANVAS_KEEP_USER_DETAILS off.

Turning the setting off stops new details being kept, and each user's own
details are cleared at their next sign-in. This clears everyone's now: the
name, login id and avatar on Canvas-linked accounts, their email (which came
from Canvas until now), and the Canvas name on every app grant. Accounts
without a Canvas link, such as password-only staff accounts, are left alone.
Run it once, straight after switching, before users add details of their own.
"""

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from oauth.models import CanvasGrant


class Command(BaseCommand):
    help = "Clear stored Canvas names, emails, login ids and avatars."

    def add_arguments(self, parser):
        parser.add_argument("--dry-run", action="store_true")
        parser.add_argument(
            "--force",
            action="store_true",
            help="Run even though CANVAS_KEEP_USER_DETAILS is on.",
        )

    def handle(self, *args, **options):
        if settings.CANVAS_KEEP_USER_DETAILS and not options["force"]:
            raise CommandError(
                "CANVAS_KEEP_USER_DETAILS is on, so the next sign-in would store "
                "these details again. Turn it off first, or pass --force."
            )
        users = get_user_model().objects.exclude(canvas_user_id__isnull=True).exclude(
            canvas_user_id=""
        )
        grants = CanvasGrant.objects.exclude(canvas_user_name="")
        user_count, grant_count = users.count(), grants.count()
        if not options["dry_run"]:
            with transaction.atomic():
                users.update(
                    canvas_name="", canvas_login_id="", canvas_avatar_url="", email=""
                )
                grants.update(canvas_user_name="")
        prefix = "Dry run: would clear" if options["dry_run"] else "Cleared"
        self.stdout.write(
            f"{prefix} details on {user_count} Canvas-linked accounts "
            f"and names on {grant_count} grants."
        )
