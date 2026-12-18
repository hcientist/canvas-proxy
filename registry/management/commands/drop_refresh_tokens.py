"""Discard the Canvas refresh tokens already stored, after turning
CANVAS_KEEP_REFRESH_TOKENS off.

Turning the setting off only stops new refresh tokens being kept. This deals
with the ones already held. A grant whose access token is still good keeps it,
loses its refresh token, and has its live proxy tokens cut back to end before
that access token does; prune_expired then revokes the grant at Canvas as it
lapses. A grant whose access token has already lapsed is revoked at Canvas now,
using the refresh token one last time, since nothing could use it afterwards.
"""

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone

from oauth.models import CANVAS_REVOKE_MARGIN, CanvasGrant


class Command(BaseCommand):
    help = "Discard stored Canvas refresh tokens (for CANVAS_KEEP_REFRESH_TOKENS=false)."

    def add_arguments(self, parser):
        parser.add_argument("--dry-run", action="store_true")
        parser.add_argument(
            "--force",
            action="store_true",
            help="Run even though CANVAS_KEEP_REFRESH_TOKENS is on.",
        )

    def handle(self, *args, **options):
        if settings.CANVAS_KEEP_REFRESH_TOKENS and not options["force"]:
            raise CommandError(
                "CANVAS_KEEP_REFRESH_TOKENS is on, so new sign-ins would store "
                "refresh tokens again. Turn it off first, or pass --force."
            )
        dry_run = options["dry_run"]
        now = timezone.now()
        grants = list(
            CanvasGrant.objects.filter(revoked_at__isnull=True)
            .exclude(refresh_token_encrypted="")
            .select_related("tier")
        )
        trimmed = revoked = 0
        for grant in grants:
            deadline = grant.access_token_expires_at
            if not deadline or deadline - CANVAS_REVOKE_MARGIN <= now:
                revoked += 1
                if not dry_run:
                    grant.revoke(at_canvas=True)
                continue
            trimmed += 1
            if dry_run:
                continue
            end = deadline - CANVAS_REVOKE_MARGIN
            with transaction.atomic():
                grant.refresh_token_encrypted = ""
                grant.save(update_fields=["refresh_token_encrypted"])
                live = grant.tokens.filter(revoked_at__isnull=True)
                live.filter(expires_at__gt=end).update(expires_at=end)
                # Refresh requests are refused now anyway; close the window too.
                live.update(refresh_token_digest=None, refresh_expires_at=end)
        prefix = "Dry run: " if dry_run else ""
        self.stdout.write(
            f"{prefix}{len(grants)} grants held a refresh token. Revoked {revoked} "
            f"whose access token had lapsed; dropped the refresh token from {trimmed}."
        )
