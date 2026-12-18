"""Developer dashboard and the staff review queue."""

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required, user_passes_test
from django.db import connection
from django.db.models import Count, Q
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_http_methods

from gateway.models import RequestLog
from oauth.models import CanvasGrant, PersonalTokenAccess

from .forms import ExternalAppForm, ProxyAppForm, ReviewForm
from .models import AccessTier, AnonymousDecision, AppKind, AppStatus, ProxyApp

staff_required = user_passes_test(lambda u: u.is_authenticated and u.is_staff)

# Editing any of these invalidates the basis on which the app was approved.
# For external apps that includes where the traffic goes and what is sent with
# it -- a reviewer approved one upstream, not whichever one is set later.
REVIEW_TRIGGERING_FIELDS = {
    "redirect_uris",
    "tier",
    "is_public_client",
    "api_base_url",
    "allowed_methods",
    "credential_style",
    "wants_refresh_tokens",
}


def home(request):
    return render(
        request,
        "registry/home.html",
        {
            "tiers": AccessTier.objects.filter(is_active=True, accepts_new_apps=True),
            "canvas_base_url": settings.CANVAS_BASE_URL,
            "proxy_base_url": settings.PROXY_BASE_URL,
        },
    )


def healthz(request):
    """Liveness probe for the container orchestrator. Never cached."""
    try:
        connection.ensure_connection()
    except Exception as exc:  # noqa: BLE001 - report, don't raise, to the probe
        return JsonResponse({"status": "error", "database": str(exc)}, status=503)

    configured = AccessTier.objects.filter(is_active=True).exclude(
        canvas_client_id=""
    ).count()
    response = JsonResponse(
        {"status": "ok", "database": "ok", "configured_tiers": configured}
    )
    response["Cache-Control"] = "no-store"
    return response


@login_required
def app_list(request):
    apps = (
        ProxyApp.objects.filter(owner=request.user)
        .select_related("tier")
        .annotate(
            active_grants=Count("grants", filter=Q(grants__revoked_at__isnull=True))
        )
    )
    return render(request, "registry/app_list.html", {"apps": apps})


def _form_class(kind):
    return ExternalAppForm if kind == AppKind.EXTERNAL else ProxyAppForm


@login_required
def app_choose_kind(request):
    """Which upstream is this app for? The two need different details."""
    return render(
        request,
        "registry/app_choose_kind.html",
        {"tiers": AccessTier.objects.filter(is_active=True, accepts_new_apps=True)},
    )


@login_required
def app_create(request, kind=AppKind.CANVAS):
    if kind not in {AppKind.CANVAS, AppKind.EXTERNAL}:
        return redirect("registry:app_choose_kind")

    form_class = _form_class(kind)
    if request.method == "POST":
        form = form_class(request.POST)
        if form.is_valid():
            # Both forms populate every field they own on commit=False, so the
            # instance is complete apart from who owns it.
            app = form.save(commit=False)
            app.owner = request.user
            app.kind = kind
            app.status = AppStatus.DRAFT
            app.save()
            if not app.is_public_client:
                _stash_secret(request, app, app.rotate_secret())
            messages.success(
                request,
                "App created. Review the details, then submit it for approval.",
            )
            return redirect("registry:app_detail", pk=app.pk)
    else:
        form = form_class()
    return render(
        request,
        "registry/app_form.html",
        {"form": form, "app": None, "kind": kind},
    )


@login_required
def app_detail(request, pk):
    app = get_object_or_404(
        ProxyApp.objects.select_related("tier", "owner", "reviewed_by"), pk=pk
    )
    if app.owner_id != request.user.pk and not request.user.is_staff:
        return _not_yours(request)

    grants = (
        CanvasGrant.objects.filter(app=app, revoked_at__isnull=True)
        .order_by("-created_at")[:25]
    )
    recent_calls = RequestLog.objects.filter(app=app)[:25]

    return render(
        request,
        "registry/app_detail.html",
        {
            "app": app,
            "grants": grants,
            "recent_calls": recent_calls,
            "revealed_secret": _pop_secret(request, app),
            "proxy_base_url": settings.PROXY_BASE_URL,
            "canvas_base_url": settings.CANVAS_BASE_URL,
            "can_edit": app.owner_id == request.user.pk,
        },
    )


@login_required
def app_edit(request, pk):
    app = get_object_or_404(ProxyApp, pk=pk, owner=request.user)
    form_class = _form_class(app.kind)
    if request.method == "POST":
        form = form_class(request.POST, instance=app)
        if form.is_valid():
            sensitive_change = REVIEW_TRIGGERING_FIELDS & set(form.changed_data)
            anonymous_change = "allow_anonymous" in form.changed_data
            app = form.save(commit=False)
            if anonymous_change:
                app.set_anonymous_request(app.allow_anonymous)
            app.save()
            if sensitive_change and app.status == AppStatus.APPROVED:
                # An approval covers a specific tier and redirect list; changing
                # either means the approval no longer describes this app.
                app.submit_for_review()
                app.save(
                    update_fields=[
                        "status",
                        "submitted_at",
                        "reviewed_by",
                        "reviewed_at",
                    ]
                )
                messages.warning(
                    request,
                    "Changing "
                    + ", ".join(sorted(sensitive_change))
                    + " sent this app back for review. Existing tokens keep working "
                    "until a reviewer decides.",
                )
            elif anonymous_change and app.anonymous_request_pending:
                # Only the anonymous route waits on a reviewer; signed-in use of
                # an approved app carries on as before.
                messages.info(
                    request,
                    "Anonymous access requested. A reviewer will decide; the app "
                    "keeps working for signed-in users meanwhile.",
                )
            else:
                messages.success(request, "App updated.")
            return redirect("registry:app_detail", pk=app.pk)
    else:
        form = form_class(instance=app)
    return render(
        request,
        "registry/app_form.html",
        {"form": form, "app": app, "kind": app.kind},
    )


@login_required
@require_http_methods(["POST"])
def app_submit(request, pk):
    app = get_object_or_404(ProxyApp, pk=pk, owner=request.user)
    if app.status == AppStatus.SUSPENDED:
        messages.error(
            request, "Suspended apps cannot be resubmitted. Contact an administrator."
        )
        return redirect("registry:app_detail", pk=app.pk)
    if not app.redirect_uris:
        messages.error(request, "Add at least one redirect URI first.")
        return redirect("registry:app_detail", pk=app.pk)

    app.submit_for_review()
    app.save(update_fields=["status", "submitted_at", "reviewed_by", "reviewed_at"])
    messages.success(request, "Submitted for review.")
    return redirect("registry:app_detail", pk=app.pk)


@login_required
@require_http_methods(["POST"])
def app_rotate_secret(request, pk):
    app = get_object_or_404(ProxyApp, pk=pk, owner=request.user)
    if app.is_public_client:
        messages.error(request, "Public clients do not have a secret.")
        return redirect("registry:app_detail", pk=app.pk)

    _stash_secret(request, app, app.rotate_secret())
    messages.warning(
        request, "New secret issued. The previous secret stopped working immediately."
    )
    return redirect("registry:app_detail", pk=app.pk)


@login_required
@require_http_methods(["POST"])
def app_revoke_grants(request, pk):
    app = get_object_or_404(ProxyApp, pk=pk, owner=request.user)
    count = 0
    for grant in app.grants.filter(revoked_at__isnull=True).select_related("tier"):
        grant.revoke(at_canvas=True)
        count += 1
    messages.success(request, f"Revoked {count} Canvas grant(s).")
    return redirect("registry:app_detail", pk=app.pk)


@login_required
@require_http_methods(["POST"])
def app_delete(request, pk):
    app = get_object_or_404(ProxyApp, pk=pk, owner=request.user)
    for grant in app.grants.filter(revoked_at__isnull=True).select_related("tier"):
        grant.revoke(at_canvas=True)
    name = app.name
    app.delete()
    messages.success(request, f"Deleted {name} and revoked its Canvas grants.")
    return redirect("registry:app_list")


# --- staff review -----------------------------------------------------------


@staff_required
def review_queue(request):
    pending = (
        ProxyApp.objects.filter(status=AppStatus.PENDING)
        .select_related("tier", "owner")
        .order_by("submitted_at")
    )
    anonymous_requests = (
        ProxyApp.objects.filter(
            kind=AppKind.EXTERNAL,
            status=AppStatus.APPROVED,
            allow_anonymous=True,
            anonymous_decision=AnonymousDecision.UNDECIDED,
        )
        .select_related("owner")
        .order_by("updated_at")
    )
    decided = (
        ProxyApp.objects.exclude(status__in=[AppStatus.PENDING, AppStatus.DRAFT])
        .select_related("tier", "owner", "reviewed_by")
        .order_by("-reviewed_at")[:25]
    )
    access_requests = PersonalTokenAccess.objects.filter(
        status=PersonalTokenAccess.Status.PENDING
    ).select_related("user", "tier").order_by("requested_at")
    access_granted = PersonalTokenAccess.objects.filter(
        status=PersonalTokenAccess.Status.APPROVED
    ).select_related("user", "tier", "decided_by")
    return render(
        request,
        "registry/review_queue.html",
        {
            "pending": pending,
            "anonymous_requests": anonymous_requests,
            "decided": decided,
            "access_requests": access_requests,
            "access_granted": access_granted,
        },
    )


@staff_required
@require_http_methods(["POST"])
def review_personal_access(request, pk):
    access = get_object_or_404(
        PersonalTokenAccess.objects.select_related("user", "tier"), pk=pk
    )
    decision = request.POST.get("decision")
    notes = request.POST.get("notes", "").strip()
    who = access.user.display_name
    if decision == "approve" and access.status == PersonalTokenAccess.Status.PENDING:
        access.approve(request.user, notes)
        messages.success(request, f"{who} can now create {access.tier.name} personal tokens.")
    elif decision == "reject" and access.status == PersonalTokenAccess.Status.PENDING:
        access.reject(request.user, notes)
        messages.success(request, f"Rejected {who}'s request for {access.tier.name} tokens.")
    elif decision == "revoke" and access.status == PersonalTokenAccess.Status.APPROVED:
        access.revoke(request.user, notes)
        messages.warning(
            request,
            f"Withdrew {who}'s {access.tier.name} approval and revoked their tokens on it.",
        )
    else:
        messages.error(request, "That request has already been decided.")
    return redirect("registry:review_queue")


@staff_required
def review_app(request, pk):
    app = get_object_or_404(
        ProxyApp.objects.select_related("tier", "owner"), pk=pk
    )
    sibling_apps = (
        ProxyApp.objects.filter(owner=app.owner).exclude(pk=app.pk).select_related("tier")
    )

    if request.method == "POST":
        form = ReviewForm(request.POST, app=app)
        if form.is_valid():
            decision = form.cleaned_data["decision"]
            notes = form.cleaned_data["notes"]
            if decision == "approve":
                anonymous = form.cleaned_data.get("approve_anonymous", False)
                app.approve(request.user, notes, anonymous=anonymous)
                if app.allow_anonymous and app.is_external:
                    granted = "with" if anonymous else "without"
                    messages.success(
                        request, f"Approved {app.name} {granted} anonymous access."
                    )
                else:
                    messages.success(request, f"Approved {app.name}.")
            elif decision == "reject":
                app.reject(request.user, notes)
                messages.success(request, f"Rejected {app.name}.")
            else:
                app.suspend(request.user, notes)
                messages.warning(
                    request,
                    f"Suspended {app.name} and revoked every Canvas grant it held.",
                )
            return redirect("registry:review_queue")
    else:
        form = ReviewForm(app=app)

    return render(
        request,
        "registry/review_app.html",
        {
            "app": app,
            "form": form,
            "sibling_apps": sibling_apps,
            "active_grants": app.grants.filter(revoked_at__isnull=True).count(),
            "recent_calls": RequestLog.objects.filter(app=app)[:20],
        },
    )


# --- helpers ----------------------------------------------------------------


def _not_yours(request):
    messages.error(request, "That app belongs to someone else.")
    return redirect("registry:app_list")


def _secret_session_key(app):
    return f"revealed_secret:{app.pk}"


def _stash_secret(request, app, secret):
    """Hold a freshly minted secret for exactly one page render."""
    request.session[_secret_session_key(app)] = secret


def _pop_secret(request, app):
    return request.session.pop(_secret_session_key(app), None)
