"""Fold each user's duplicate grants for an app into one.

Re-authorizing an app now reuses the user's existing grant, but grants created
before that rule are still there, each holding its own Canvas token and so its
own row under the user's Approved Integrations. This keeps the newest grant
per app and user, moves the others' proxy tokens onto it so nothing using them
breaks, and revokes the others' Canvas tokens.
"""

from django.core.management.base import BaseCommand
from django.db import transaction
from django.db.models import Count

from oauth.models import CanvasGrant


class Command(BaseCommand):
    help = "Fold duplicate active grants per app and Canvas user into the newest one."

    def add_arguments(self, parser):
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Report what would be folded without changing anything.",
        )

    def handle(self, *args, **options):
        dry_run = options["dry_run"]
        pairs = (
            CanvasGrant.objects.filter(revoked_at__isnull=True)
            .exclude(canvas_user_id="")
            .values("app_id", "canvas_user_id")
            .annotate(n=Count("id"))
            .filter(n__gt=1)
        )

        folded = revoked = 0
        for pair in pairs:
            with transaction.atomic():
                grants = list(
                    CanvasGrant.objects.select_for_update(of=("self",))
                    .filter(
                        app_id=pair["app_id"],
                        canvas_user_id=pair["canvas_user_id"],
                        revoked_at__isnull=True,
                    )
                    .select_related("app", "tier")
                    .order_by("-created_at")
                )
                if len(grants) < 2:
                    continue
                keep, extras = grants[0], grants[1:]
                if options["verbosity"] > 1:
                    self.stdout.write(
                        f"{keep.app.name} / canvas user {keep.canvas_user_id}: "
                        f"{len(extras)} into {keep.pk}"
                    )
                folded += len(extras)
                if dry_run:
                    continue
                superseded = CanvasGrant.fold(keep, extras)

            # After commit, as in the authorization callback.
            for token in superseded:
                revoked += bool(token.revoke())

        if options["verbosity"] > 0:
            if dry_run:
                self.stdout.write(f"would fold {folded} duplicate grants")
            else:
                self.stdout.write(
                    f"folded {folded} duplicate grants; "
                    f"revoked {revoked} Canvas tokens"
                )
