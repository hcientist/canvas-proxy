"""Delete spent OAuth state and aged-out audit rows. Run from cron, daily.

Also revokes grants no app can reach any more, so their Canvas tokens stop
showing under the user's Approved Integrations. That includes grants holding no
Canvas refresh token (CANVAS_KEEP_REFRESH_TOKENS off) whose access token is
about to lapse: Canvas only accepts a revocation while the token is still
valid, so with that setting off, run this every few minutes, not daily.
"""

from django.conf import settings
from django.core.management.base import BaseCommand
from django.db.models import Exists, OuterRef, Q
from django.utils import timezone

from gateway.models import RequestLog
from oauth.models import (
    CANVAS_REVOKE_MARGIN,
    AuthorizationCode,
    AuthorizationRequest,
    CanvasGrant,
    ProxyToken,
)

# A grant this new may still be waiting for its authorization code to be
# exchanged, so it is left alone even if it has no tokens yet.
ORPHAN_GRACE = timezone.timedelta(days=1)


def orphaned_grants(now):
    """Active grants with no proxy token that is still usable or refreshable."""
    # A reused grant keeps its old created_at, so a pending code is checked too.
    pending_code = AuthorizationCode.objects.filter(
        grant=OuterRef("pk"), consumed_at__isnull=True, expires_at__gt=now
    )
    usable_token = ProxyToken.objects.filter(
        grant=OuterRef("pk"), revoked_at__isnull=True
    ).filter(
        Q(expires_at__gt=now)
        | Q(refresh_expires_at__isnull=True)
        | Q(refresh_expires_at__gt=now)
    )
    return (
        CanvasGrant.objects.filter(
            revoked_at__isnull=True, created_at__lt=now - ORPHAN_GRACE
        )
        .exclude(Exists(usable_token))
        .exclude(Exists(pending_code))
        .select_related("tier")
    )


def lapsing_grants(now):
    """Active grants with no Canvas refresh token whose access token is ending.

    Their proxy tokens have already expired (they end CANVAS_REVOKE_MARGIN
    early), so revoking now loses nothing and clears the Canvas-side entry.
    """
    return CanvasGrant.objects.filter(
        revoked_at__isnull=True,
        refresh_token_encrypted="",
        access_token_expires_at__lte=now + CANVAS_REVOKE_MARGIN,
    ).exclude(access_token_encrypted="").select_related("tier")


class Command(BaseCommand):
    help = "Remove expired authorization state, dead tokens and old request logs."

    def add_arguments(self, parser):
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Report what would be deleted without deleting it.",
        )

    def handle(self, *args, **options):
        now = timezone.now()
        dry_run = options["dry_run"]

        # Keep dead refresh tokens around for a grace period so replay
        # detection still has something to match against.
        token_cutoff = now - timezone.timedelta(days=7)
        log_cutoff = now - timezone.timedelta(days=settings.REQUEST_LOG_RETENTION_DAYS)

        orphans = list(orphaned_grants(now))
        seen = {grant.pk for grant in orphans}
        orphans += [g for g in lapsing_grants(now) if g.pk not in seen]
        if not dry_run:
            for grant in orphans:
                grant.revoke(at_canvas=True)
        if options["verbosity"] > 0:
            verb = "would revoke" if dry_run else "revoked"
            self.stdout.write(f"{verb} {len(orphans)} orphaned grants")

        targets = [
            ("authorization requests", AuthorizationRequest.objects.filter(expires_at__lt=now)),
            ("authorization codes", AuthorizationCode.objects.filter(expires_at__lt=now)),
            (
                "expired proxy tokens",
                ProxyToken.objects.filter(
                    expires_at__lt=token_cutoff, refresh_expires_at__lt=token_cutoff
                ),
            ),
            ("request logs", RequestLog.objects.filter(created_at__lt=log_cutoff)),
        ]

        for label, queryset in targets:
            count = queryset.count()
            if not dry_run and count:
                queryset.delete()
            if options["verbosity"] > 0:
                verb = "would delete" if dry_run else "deleted"
                self.stdout.write(f"{verb} {count} {label}")
