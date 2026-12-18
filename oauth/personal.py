"""Personal tokens: a signed-in user mints a short-lived token for their own scripts.

A script written against Canvas with a personal access token -- canvasapi, or
plain requests -- can point at this host with one of these instead. Nothing
new is trusted to make that work. Each tier has one built-in app, owned by a
system user, that goes through the same consent screen and Canvas flow as any
registered app; only its redirect URI comes back here instead of to a third
party, and this module swaps the code for a token on the user's behalf.

Some tiers (`personal_tokens_need_approval`) hand personal tokens only to users
a staff member has approved. Asking for one of those without approval files a
`PersonalTokenAccess` request instead of starting the flow; once approved, the
user goes through the same flow as on any other tier.

The tokens never refresh. When the last one on a grant lapses, prune_expired
finds the grant orphaned and revokes its Canvas token, and revoking the last
live one here does the same at once.
"""

import base64
import hashlib
import logging
from urllib.parse import urlencode

from django import forms
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_http_methods

from canvasclient import crypto
from registry.models import AccessTier, AppStatus, ProxyApp

from .models import AuthorizationCode, PersonalTokenAccess, ProxyToken

logger = logging.getLogger(__name__)

SYSTEM_USERNAME = "personal-tokens"
SESSION_KEY = "personal_token_requests"
# Enough for a few tabs started at once, without letting the session grow.
MAX_PENDING = 5

LIFETIMES = [
    (8 * 3600, "8 hours"),
    (24 * 3600, "1 day"),
    (7 * 24 * 3600, "7 days"),
]


def callback_uri():
    return f"{settings.PROXY_BASE_URL}{reverse('personal:callback')}"


def offered_tiers():
    return AccessTier.objects.filter(is_active=True, accepts_new_apps=True).exclude(
        canvas_client_id=""
    )


def lifetime_choices():
    if not settings.CANVAS_KEEP_REFRESH_TOKENS:
        # The token can't outlive the Canvas token behind it, which is
        # Canvas's to set (an hour by default).
        return [(3600, "About an hour (as long as the Canvas token lasts)")]
    return [
        (seconds, label)
        for seconds, label in LIFETIMES
        if seconds <= settings.PERSONAL_TOKEN_MAX_TTL
    ] or [(settings.PERSONAL_TOKEN_MAX_TTL, "Maximum allowed")]


def personal_app(tier):
    """The built-in app for this tier, created the first time it is needed."""
    owner, _ = get_user_model().objects.get_or_create(
        username=SYSTEM_USERNAME, defaults={"is_active": False}
    )
    app, _ = ProxyApp.objects.get_or_create(
        is_personal=True,
        tier=tier,
        defaults={
            "owner": owner,
            "name": f"Personal tokens ({tier.name})",
            "description": "A token for your own scripts, in place of a Canvas "
            "personal access token. It expires and cannot be refreshed.",
            "status": AppStatus.APPROVED,
            "is_public_client": True,
            "redirect_uris": [callback_uri()],
        },
    )
    if app.redirect_uris != [callback_uri()]:
        # PROXY_BASE_URL changed since the app was created.
        app.redirect_uris = [callback_uri()]
        app.save(update_fields=["redirect_uris"])
    return app


class TierChoiceField(forms.ModelChoiceField):
    def __init__(self, *args, user=None, **kwargs):
        self.user = user
        super().__init__(*args, **kwargs)

    def label_from_instance(self, tier):
        if self.user is not None and not PersonalTokenAccess.allows(self.user, tier):
            return f"{tier.name} (needs approval)"
        return tier.name


class PersonalTokenForm(forms.Form):
    label = forms.CharField(
        max_length=100,
        help_text="What it is for, so you can tell your tokens apart.",
    )
    tier = TierChoiceField(
        queryset=AccessTier.objects.none(), empty_label=None, label="Access level"
    )
    lifetime = forms.TypedChoiceField(coerce=int, choices=(), label="Expires after")
    reason = forms.CharField(
        required=False,
        widget=forms.Textarea(attrs={"rows": 3}),
        label="Why you need it",
        help_text="Only for access levels that need approval. A staff member "
        "reads this before letting you create tokens at that level.",
    )

    def __init__(self, *args, user=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.user = user
        self.fields["tier"].queryset = offered_tiers()
        self.fields["tier"].user = user
        self.fields["lifetime"].choices = lifetime_choices()

    def clean(self):
        cleaned = super().clean()
        tier = cleaned.get("tier")
        if tier is None or self.user is None:
            return cleaned
        if PersonalTokenAccess.allows(self.user, tier):
            return cleaned
        pending = PersonalTokenAccess.objects.filter(
            user=self.user, tier=tier, status=PersonalTokenAccess.Status.PENDING
        ).exists()
        if pending:
            raise forms.ValidationError(
                f"Your request for {tier.name} tokens is still waiting for a staff member."
            )
        if not cleaned.get("reason", "").strip():
            self.add_error(
                "reason", f"{tier.name} tokens need approval. Say what you need them for."
            )
        return cleaned


def _user_tokens(user):
    return ProxyToken.objects.filter(
        grant__app__is_personal=True,
        grant__canvas_user_id=user.canvas_user_id,
    ).select_related("grant__tier")


def _render_index(request, form, status=200):
    tokens = []
    if request.user.is_canvas_linked:
        tokens = _user_tokens(request.user).filter(
            revoked_at__isnull=True, expires_at__gt=timezone.now()
        )
    return render(
        request,
        "oauth/personal_tokens.html",
        {
            "form": form,
            "tokens": tokens,
            "access_requests": PersonalTokenAccess.objects.filter(
                user=request.user, tier__personal_tokens_need_approval=True
            ).select_related("tier"),
            "proxy_base_url": settings.PROXY_BASE_URL,
        },
        status=status,
    )


@login_required
def index(request):
    return _render_index(request, PersonalTokenForm(user=request.user))


def _request_access(request, tier, reason):
    access, created = PersonalTokenAccess.objects.get_or_create(
        user=request.user, tier=tier, defaults={"reason": reason}
    )
    if not created:
        # Asking again after a rejection or revocation reopens the request.
        access.status = PersonalTokenAccess.Status.PENDING
        access.reason = reason
        access.requested_at = timezone.now()
        access.decided_at = None
        access.decided_by = None
        access.notes = ""
        access.save()
    logger.info("Personal token access requested: %s on %s", request.user, tier.slug)
    messages.success(
        request,
        f"Asked for {tier.name} personal tokens. You can create them once a "
        "staff member approves the request.",
    )
    return redirect("personal:index")


@login_required
@require_http_methods(["POST"])
def create(request):
    if not request.user.is_canvas_linked:
        messages.error(request, "Sign in with Canvas to create personal tokens.")
        return redirect("personal:index")

    form = PersonalTokenForm(request.POST, user=request.user)
    if not form.is_valid():
        return _render_index(request, form, status=400)

    tier = form.cleaned_data["tier"]
    if not PersonalTokenAccess.allows(request.user, tier):
        return _request_access(request, tier, form.cleaned_data["reason"].strip())

    app = personal_app(tier)
    state = crypto.generate_token(24)
    verifier = crypto.generate_token(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode()
    )

    pending = request.session.get(SESSION_KEY, {})
    pending[state] = {
        "verifier": verifier,
        "tier_id": tier.pk,
        "label": form.cleaned_data["label"],
        "lifetime": form.cleaned_data["lifetime"],
    }
    request.session[SESSION_KEY] = dict(list(pending.items())[-MAX_PENDING:])

    params = {
        "client_id": app.client_id,
        "redirect_uri": callback_uri(),
        "response_type": "code",
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    return redirect(f"{reverse('oauth:authorize')}?{urlencode(params)}")


@login_required
@require_http_methods(["GET"])
def callback(request):
    pending = request.session.get(SESSION_KEY, {})
    started = pending.pop(request.GET.get("state", ""), None)
    request.session[SESSION_KEY] = pending
    if not started:
        messages.error(request, "That token request was not started here, or has already finished.")
        return redirect("personal:index")

    if request.GET.get("error"):
        messages.error(
            request,
            request.GET.get("error_description") or "The token request was declined.",
        )
        return redirect("personal:index")

    auth_code = (
        AuthorizationCode.objects.select_related("grant", "app")
        .filter(code_digest=crypto.token_digest(request.GET.get("code", "")))
        .first()
    )
    if (
        not auth_code
        or not auth_code.app.is_personal
        or auth_code.app.tier_id != started["tier_id"]
        or not auth_code.is_live
        or not auth_code.verify_pkce(started["verifier"])
    ):
        messages.error(request, "The token request could not be completed. Start again.")
        return redirect("personal:index")

    grant = auth_code.grant
    if grant.canvas_user_id != request.user.canvas_user_id:
        # Canvas was signed in as someone other than this dashboard user, as on
        # a shared computer. Their grant stays theirs; just don't hand it over.
        auth_code.consumed_at = timezone.now()
        auth_code.save(update_fields=["consumed_at"])
        messages.error(
            request,
            "Canvas authorized a different account from the one signed in here. "
            "Sign out of Canvas, or in here, and try again.",
        )
        return redirect("personal:index")

    if not PersonalTokenAccess.allows(request.user, auth_code.app.tier):
        # Approval was withdrawn while the user was away at Canvas.
        auth_code.consumed_at = timezone.now()
        auth_code.save(update_fields=["consumed_at"])
        messages.error(request, "You no longer have approval for that access level.")
        return redirect("personal:index")

    with transaction.atomic():
        auth_code.consumed_at = timezone.now()
        auth_code.save(update_fields=["consumed_at"])
        proxy_token, access_raw, _ = ProxyToken.issue(
            grant,
            lifetime=started["lifetime"],
            refreshable=False,
            label=started["label"],
        )

    response = render(
        request,
        "oauth/personal_token_created.html",
        {
            "token": proxy_token,
            "access_token": access_raw,
            "proxy_base_url": settings.PROXY_BASE_URL,
        },
    )
    response["Cache-Control"] = "no-store"
    return response


@login_required
@require_http_methods(["POST"])
def revoke(request, token_id):
    token = get_object_or_404(_user_tokens(request.user), pk=token_id)
    token.revoke()
    grant = token.grant
    still_live = grant.tokens.filter(
        revoked_at__isnull=True, expires_at__gt=timezone.now()
    ).exists()
    if grant.is_active and not still_live:
        # Nothing left needs the Canvas token, so don't wait for the pruner.
        grant.revoke(at_canvas=True)
    messages.success(request, f"Revoked “{token.label or 'token'}”.")
    return redirect("personal:index")
