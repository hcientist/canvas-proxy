"""Storage for the OAuth2 flow this proxy runs on behalf of registered apps.

Three kinds of credential live here:

* `CanvasGrant`  -- the real Canvas access/refresh pair, encrypted at rest.
  Never leaves the server.
* `AuthorizationCode` / `ProxyToken` -- credentials the proxy issues to an app.
  Only HMAC digests are stored, so a database leak does not yield usable tokens.
* `AuthorizationRequest` -- short-lived state held while the end user is away
  at Canvas granting consent.
"""

import base64
import hashlib
import logging
import uuid
from dataclasses import dataclass

from django.conf import settings
from django.db import models
from django.utils import timezone

from canvasclient import client, crypto

logger = logging.getLogger(__name__)

# A grant without a Canvas refresh token dies with its access token. Proxy
# tokens on it end this long before then, and prune_expired revokes the grant
# in that window, while Canvas still accepts the token for the revocation.
CANVAS_REVOKE_MARGIN = timezone.timedelta(minutes=5)


@dataclass
class CanvasToken:
    """A Canvas token pair taken off a grant, kept long enough to revoke it."""

    access_token: str
    refresh_token: str = ""
    expires_at: object = None
    tier: object = None

    def revoke(self):
        """Revoke at Canvas, refreshing first if the access token has expired.

        Canvas authenticates the revocation with the token being revoked, so an
        expired access token gets a 401 and the integration stays listed under
        the user's Approved Integrations. The refresh token outlives it, so swap
        it for a live access token and revoke that instead.
        """
        access_token = self.access_token
        stale = self.expires_at and timezone.now() >= self.expires_at - timezone.timedelta(
            seconds=120
        )
        if stale and self.refresh_token and self.tier:
            try:
                access_token = client.refresh_token(
                    client_id=self.tier.canvas_client_id,
                    client_secret=self.tier.canvas_client_secret,
                    refresh_token_value=self.refresh_token,
                )["access_token"]
            except client.CanvasError as exc:
                logger.warning("Could not refresh a Canvas token to revoke it: %s", exc)
        return client.revoke(access_token)


class AuthorizationRequest(models.Model):
    """In-flight authorization: the app asked, the user is off at Canvas."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    app = models.ForeignKey(
        "registry.ProxyApp", on_delete=models.CASCADE, related_name="auth_requests"
    )
    redirect_uri = models.URLField(max_length=500)
    client_state = models.CharField(max_length=500, blank=True)
    proxy_state = models.CharField(max_length=128, unique=True)
    code_challenge = models.CharField(max_length=128, blank=True)
    code_challenge_method = models.CharField(max_length=10, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    consumed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        indexes = [models.Index(fields=["expires_at"])]

    def __str__(self):
        return f"auth request for {self.app_id}"

    @property
    def is_live(self):
        return self.consumed_at is None and self.expires_at > timezone.now()

    @classmethod
    def start(cls, app, redirect_uri, client_state, code_challenge="", method=""):
        return cls.objects.create(
            app=app,
            redirect_uri=redirect_uri,
            client_state=client_state[:500],
            proxy_state=crypto.generate_token(32),
            code_challenge=code_challenge,
            code_challenge_method=method,
            expires_at=timezone.now()
            + timezone.timedelta(seconds=settings.AUTHORIZATION_REQUEST_TTL),
        )


class CanvasGrant(models.Model):
    """One end user's authorization of one app.

    For a Canvas app this holds the live Canvas token pair, encrypted. For an
    external app there is no Canvas token to hold -- Canvas is consulted only to
    establish who the user is, and that token is revoked immediately -- so the
    token fields stay empty and the row exists to bind proxy tokens to a
    known Canvas identity, and to be revocable.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    app = models.ForeignKey(
        "registry.ProxyApp", on_delete=models.CASCADE, related_name="grants"
    )
    tier = models.ForeignKey(
        "registry.AccessTier",
        on_delete=models.PROTECT,
        related_name="grants",
        null=True,
        blank=True,
        help_text="Canvas apps only; external apps have no developer key.",
    )
    canvas_user_id = models.CharField(max_length=64)
    canvas_user_name = models.CharField(max_length=255, blank=True)
    canvas_global_id = models.CharField(max_length=64, blank=True)

    access_token_encrypted = models.TextField(blank=True)
    refresh_token_encrypted = models.TextField(blank=True)
    access_token_expires_at = models.DateTimeField(null=True, blank=True)
    scopes = models.JSONField(default=list, blank=True)

    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ("-created_at",)
        indexes = [
            models.Index(fields=["app", "canvas_user_id"]),
            models.Index(fields=["revoked_at"]),
        ]

    def __str__(self):
        return f"{self.app.name} / canvas user {self.canvas_user_id}"

    @classmethod
    def record_authorization(cls, app, tier, canvas_user, payload):
        """Bind a completed Canvas authorization to this app and user.

        Every Canvas token shows as its own row under the user's Approved
        Integrations, so a user who authorizes the same app again must not get
        a second live token. If they already hold an active grant for the app,
        the fresh token replaces the old one on that grant, and the proxy
        tokens already issued against it keep working (another device, say).
        Any further active grants for the pair, left over from before this
        rule, are folded into it the same way.

        Must run inside a transaction. Returns ``(grant, superseded)``, where
        ``superseded`` lists the `CanvasToken`s no longer referenced by any
        grant. The caller revokes them at Canvas once the transaction has
        committed, so a rollback never leaves a grant holding a dead token.
        """
        canvas_user_id = str(canvas_user.get("id") or "")
        identity = {
            "tier": None if app.is_external else tier,
            "canvas_user_id": canvas_user_id,
            "canvas_user_name": str(canvas_user.get("name") or "")[:255],
            "canvas_global_id": str(canvas_user.get("global_id") or ""),
            "scopes": [] if app.is_external else list(tier.scopes or []),
        }

        existing = []
        if canvas_user_id:
            # Without a user id there is nothing safe to match on.
            existing = list(
                cls.objects.select_for_update()
                .filter(app=app, canvas_user_id=canvas_user_id, revoked_at__isnull=True)
                .order_by("-created_at")
            )

        superseded = []
        if existing:
            grant = existing[0]
            if grant.holds_canvas_token:
                superseded.append(grant.canvas_token())
            superseded += cls.fold(grant, existing[1:])
            for field, value in identity.items():
                setattr(grant, field, value)
        else:
            grant = cls(app=app, **identity)

        if app.is_external:
            # Identity was the only thing needed; the caller hands this token
            # straight back, so the grant never holds Canvas access.
            grant.access_token_encrypted = ""
            grant.refresh_token_encrypted = ""
            grant.access_token_expires_at = None
            superseded.append(CanvasToken(payload["access_token"]))
        else:
            # A fresh authorization always carries a refresh token, so nothing
            # from the replaced token pair survives.
            grant.store_canvas_payload(payload)
        grant.save()
        return grant, superseded

    @classmethod
    def fold(cls, grant, extras):
        """Move the extras' proxy tokens and codes onto ``grant``, then retire them.

        Anything already issued against an extra keeps working, now backed by
        ``grant``'s Canvas token. Must run inside a transaction; returns the
        extras' `CanvasToken`s for the caller to revoke after commit.
        """
        superseded = []
        for extra in extras:
            if extra.holds_canvas_token:
                superseded.append(extra.canvas_token())
            extra.tokens.update(grant=grant)
            extra.auth_codes.update(grant=grant)
            extra.revoke(at_canvas=False)
        return superseded

    @property
    def is_active(self):
        return self.revoked_at is None

    @property
    def holds_canvas_token(self):
        return bool(self.access_token_encrypted)

    @property
    def access_token(self):
        return crypto.decrypt(self.access_token_encrypted)

    @property
    def refresh_token(self):
        return crypto.decrypt(self.refresh_token_encrypted)

    def canvas_token(self):
        return CanvasToken(
            access_token=self.access_token,
            refresh_token=self.refresh_token if self.refresh_token_encrypted else "",
            expires_at=self.access_token_expires_at,
            tier=self.tier,
        )

    def store_canvas_payload(self, payload):
        """Persist the token fields from a Canvas token response."""
        self.access_token_encrypted = crypto.encrypt(payload["access_token"])
        if not settings.CANVAS_KEEP_REFRESH_TOKENS:
            # Dropped on receipt: the grant lasts as long as this access token.
            self.refresh_token_encrypted = ""
        elif payload.get("refresh_token"):
            # Canvas omits refresh_token on refresh responses; keep the old one.
            self.refresh_token_encrypted = crypto.encrypt(payload["refresh_token"])
        expires_in = payload.get("expires_in")
        self.access_token_expires_at = (
            timezone.now() + timezone.timedelta(seconds=int(expires_in))
            if expires_in
            else None
        )

    @property
    def canvas_deadline(self):
        """When this grant stops reaching Canvas, or None if it can renew itself.

        Only a grant holding a Canvas access token but no refresh token has
        one; proxy tokens issued on it end CANVAS_REVOKE_MARGIN before it.
        """
        if self.refresh_token_encrypted or not self.access_token_encrypted:
            return None
        return self.access_token_expires_at

    def needs_refresh(self, skew_seconds=120):
        if not self.access_token_expires_at:
            return False
        return timezone.now() >= self.access_token_expires_at - timezone.timedelta(
            seconds=skew_seconds
        )

    def refresh(self):
        """Mint a fresh Canvas access token. Raises CanvasError on failure."""
        if not self.refresh_token_encrypted:
            raise client.CanvasError("This grant has no Canvas refresh token.")
        payload = client.refresh_token(
            client_id=self.tier.canvas_client_id,
            client_secret=self.tier.canvas_client_secret,
            refresh_token_value=self.refresh_token,
        )
        self.store_canvas_payload(payload)
        self.save(
            update_fields=[
                "access_token_encrypted",
                "refresh_token_encrypted",
                "access_token_expires_at",
            ]
        )
        return self

    def usable_access_token(self):
        """The Canvas token to send upstream, refreshing it first if stale."""
        if self.needs_refresh() and self.refresh_token_encrypted:
            self.refresh()
        # Without a refresh token the stored one is all there is; proxy tokens
        # on such a grant expire before it does.
        return self.access_token

    def revoke(self, at_canvas=True):
        # External-app grants never held a Canvas token, so there is nothing
        # upstream to revoke -- only the proxy tokens issued against this row.
        if at_canvas and self.access_token_encrypted:
            self.canvas_token().revoke()
        self.revoked_at = timezone.now()
        self.access_token_encrypted = ""
        self.refresh_token_encrypted = ""
        self.save(
            update_fields=[
                "revoked_at",
                "access_token_encrypted",
                "refresh_token_encrypted",
            ]
        )
        self.tokens.filter(revoked_at__isnull=True).update(revoked_at=timezone.now())


class AuthorizationCode(models.Model):
    """Single-use code handed back to the app's redirect_uri."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    code_digest = models.CharField(max_length=64, unique=True)
    app = models.ForeignKey(
        "registry.ProxyApp", on_delete=models.CASCADE, related_name="auth_codes"
    )
    grant = models.ForeignKey(
        CanvasGrant, on_delete=models.CASCADE, related_name="auth_codes"
    )
    redirect_uri = models.URLField(max_length=500)
    code_challenge = models.CharField(max_length=128, blank=True)
    code_challenge_method = models.CharField(max_length=10, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    consumed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        indexes = [models.Index(fields=["expires_at"])]

    @classmethod
    def issue(cls, app, grant, redirect_uri, code_challenge="", method=""):
        raw = crypto.generate_token(32)
        cls.objects.create(
            code_digest=crypto.token_digest(raw),
            app=app,
            grant=grant,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            code_challenge_method=method,
            expires_at=timezone.now()
            + timezone.timedelta(seconds=settings.AUTHORIZATION_CODE_TTL),
        )
        return raw

    @property
    def is_live(self):
        return self.consumed_at is None and self.expires_at > timezone.now()

    def verify_pkce(self, verifier):
        """Check a PKCE verifier. No challenge stored means PKCE wasn't used."""
        if not self.code_challenge:
            return True
        if not verifier:
            return False
        if self.code_challenge_method.upper() == "S256":
            digest = hashlib.sha256(verifier.encode("ascii")).digest()
            computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        else:
            computed = verifier
        return crypto.constant_time_equals(computed, self.code_challenge)


class ProxyToken(models.Model):
    """An access/refresh pair the proxy issued to an app."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    grant = models.ForeignKey(
        CanvasGrant, on_delete=models.CASCADE, related_name="tokens"
    )
    access_token_digest = models.CharField(max_length=64, unique=True)
    refresh_token_digest = models.CharField(
        max_length=64, unique=True, null=True, blank=True
    )
    expires_at = models.DateTimeField()
    refresh_expires_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    replaced_by = models.ForeignKey(
        "self", null=True, blank=True, on_delete=models.SET_NULL, related_name="replaces"
    )
    label = models.CharField(
        max_length=100, blank=True, help_text="The user's name for a personal token."
    )

    class Meta:
        ordering = ("-created_at",)
        indexes = [models.Index(fields=["expires_at"])]

    def __str__(self):
        return f"token for {self.grant_id}"

    @classmethod
    def issue(cls, grant, lifetime=None, refreshable=True, label=""):
        """Create a token pair, returning (instance, access_raw, refresh_raw).

        A non-refreshable token gets no refresh token, and its refresh window
        closes when it expires, so prune_expired sees the grant as orphaned
        once the last such token lapses. A grant without a Canvas refresh
        token issues only non-refreshable tokens, ending before its Canvas
        token does.
        """
        # Refreshing can't carry a grant past its Canvas token either.
        refreshable = refreshable and not grant.canvas_deadline
        access_raw = crypto.generate_token(40)
        refresh_raw = crypto.generate_token(40) if refreshable else None
        now = timezone.now()
        expires_at = now + timezone.timedelta(
            seconds=lifetime or settings.ACCESS_TOKEN_TTL
        )
        if grant.canvas_deadline:
            # The grant can't outlive its Canvas token, so neither can this.
            expires_at = min(expires_at, grant.canvas_deadline - CANVAS_REVOKE_MARGIN)
        token = cls.objects.create(
            grant=grant,
            access_token_digest=crypto.token_digest(access_raw),
            refresh_token_digest=crypto.token_digest(refresh_raw) if refreshable else None,
            expires_at=expires_at,
            refresh_expires_at=now
            + timezone.timedelta(seconds=settings.REFRESH_TOKEN_TTL)
            if refreshable
            else expires_at,
            label=label,
        )
        return token, access_raw, refresh_raw

    @property
    def is_live(self):
        return self.revoked_at is None and self.expires_at > timezone.now()

    @property
    def refresh_is_live(self):
        return self.revoked_at is None and (
            self.refresh_expires_at is None or self.refresh_expires_at > timezone.now()
        )

    def revoke(self):
        if self.revoked_at is None:
            self.revoked_at = timezone.now()
            self.save(update_fields=["revoked_at"])

    @classmethod
    def lookup_access(cls, raw):
        return (
            cls.objects.select_related("grant__app__tier")
            .filter(access_token_digest=crypto.token_digest(raw))
            .first()
        )

    @classmethod
    def lookup_refresh(cls, raw):
        return (
            cls.objects.select_related("grant__app__tier")
            .filter(refresh_token_digest=crypto.token_digest(raw))
            .first()
        )


class PersonalTokenAccess(models.Model):
    """A user's standing permission to create personal tokens on a gated tier.

    Tiers with `personal_tokens_need_approval` set offer personal tokens only
    to users a staff member has approved. Approval is per user and tier, not
    per token: once approved, the user creates tokens as on any other tier.
    """

    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        APPROVED = "approved", "Approved"
        REJECTED = "rejected", "Rejected"
        REVOKED = "revoked", "Revoked"

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="personal_token_access",
    )
    tier = models.ForeignKey(
        "registry.AccessTier",
        on_delete=models.CASCADE,
        related_name="personal_token_access",
    )
    status = models.CharField(
        max_length=20, choices=Status.choices, default=Status.PENDING
    )
    reason = models.TextField(help_text="Why the user needs this access level.")
    requested_at = models.DateTimeField(default=timezone.now)
    decided_at = models.DateTimeField(null=True, blank=True)
    decided_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
    )
    notes = models.TextField(blank=True, help_text="Reviewer notes, shown to the user.")

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=("user", "tier"), name="one_personal_token_access_per_tier"
            )
        ]
        ordering = ("-requested_at",)
        verbose_name_plural = "personal token access"

    def __str__(self):
        return f"{self.user} on {self.tier}: {self.get_status_display()}"

    @staticmethod
    def allows(user, tier):
        """May this user create personal tokens on this tier right now?"""
        if not tier.personal_tokens_need_approval or user.is_staff:
            return True
        return PersonalTokenAccess.objects.filter(
            user=user, tier=tier, status=PersonalTokenAccess.Status.APPROVED
        ).exists()

    def _decide(self, status, reviewer, notes):
        self.status = status
        self.decided_by = reviewer
        self.decided_at = timezone.now()
        self.notes = notes
        self.save(update_fields=["status", "decided_by", "decided_at", "notes"])

    def approve(self, reviewer, notes=""):
        self._decide(self.Status.APPROVED, reviewer, notes)

    def reject(self, reviewer, notes=""):
        self._decide(self.Status.REJECTED, reviewer, notes)

    def revoke(self, reviewer, notes=""):
        """Withdraw approval and kill the user's personal tokens on this tier."""
        self._decide(self.Status.REVOKED, reviewer, notes)
        if not self.user.canvas_user_id:
            return
        grants = CanvasGrant.objects.filter(
            app__is_personal=True,
            tier=self.tier,
            canvas_user_id=self.user.canvas_user_id,
            revoked_at__isnull=True,
        )
        for grant in grants:
            grant.revoke(at_canvas=True)
