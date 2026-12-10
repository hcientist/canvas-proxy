from django.contrib import admin, messages

from .models import (
    AuthorizationCode,
    AuthorizationRequest,
    CanvasGrant,
    PersonalTokenAccess,
    ProxyToken,
)


@admin.register(CanvasGrant)
class CanvasGrantAdmin(admin.ModelAdmin):
    list_display = (
        "id",
        "app",
        "canvas_user_id",
        "canvas_user_name",
        "created_at",
        "last_used_at",
        "revoked_at",
    )
    list_filter = ("tier", "app", "revoked_at")
    search_fields = ("canvas_user_id", "canvas_user_name", "app__name")
    readonly_fields = (
        "app",
        "tier",
        "canvas_user_id",
        "canvas_user_name",
        "canvas_global_id",
        "access_token_expires_at",
        "scopes",
        "created_at",
        "last_used_at",
        "revoked_at",
    )
    exclude = ("access_token_encrypted", "refresh_token_encrypted")
    actions = ("revoke_selected",)

    @admin.action(description="Revoke selected grants (also at Canvas)")
    def revoke_selected(self, request, queryset):
        count = 0
        for grant in queryset.filter(revoked_at__isnull=True):
            grant.revoke(at_canvas=True)
            count += 1
        self.message_user(request, f"Revoked {count} grant(s).", messages.WARNING)

    def has_add_permission(self, request):
        return False


@admin.register(ProxyToken)
class ProxyTokenAdmin(admin.ModelAdmin):
    list_display = ("id", "grant", "created_at", "expires_at", "last_used_at", "revoked_at")
    list_filter = ("revoked_at",)
    readonly_fields = tuple(
        f.name for f in ProxyToken._meta.fields if f.name != "revoked_at"
    )

    def has_add_permission(self, request):
        return False


@admin.register(AuthorizationRequest)
class AuthorizationRequestAdmin(admin.ModelAdmin):
    list_display = ("id", "app", "created_at", "expires_at", "consumed_at")
    readonly_fields = tuple(f.name for f in AuthorizationRequest._meta.fields)

    def has_add_permission(self, request):
        return False


@admin.register(AuthorizationCode)
class AuthorizationCodeAdmin(admin.ModelAdmin):
    list_display = ("id", "app", "created_at", "expires_at", "consumed_at")
    readonly_fields = tuple(f.name for f in AuthorizationCode._meta.fields)

    def has_add_permission(self, request):
        return False


@admin.register(PersonalTokenAccess)
class PersonalTokenAccessAdmin(admin.ModelAdmin):
    list_display = ("user", "tier", "status", "requested_at", "decided_by", "decided_at")
    list_filter = ("status", "tier")
    search_fields = ("user__username", "user__canvas_name", "reason")
    readonly_fields = ("user", "tier", "status", "reason", "requested_at", "decided_at", "decided_by")
    actions = ("approve_selected", "reject_selected", "revoke_selected")

    @admin.action(description="Approve selected pending requests")
    def approve_selected(self, request, queryset):
        pending = queryset.filter(status=PersonalTokenAccess.Status.PENDING)
        for access in pending:
            access.approve(request.user, "Approved from the admin.")
        self.message_user(request, f"Approved {len(pending)} request(s).")

    @admin.action(description="Reject selected pending requests")
    def reject_selected(self, request, queryset):
        pending = queryset.filter(status=PersonalTokenAccess.Status.PENDING)
        for access in pending:
            access.reject(request.user, "Rejected from the admin.")
        self.message_user(request, f"Rejected {len(pending)} request(s).")

    @admin.action(description="Withdraw approval and revoke the user's tokens")
    def revoke_selected(self, request, queryset):
        approved = queryset.filter(status=PersonalTokenAccess.Status.APPROVED)
        for access in approved:
            access.revoke(request.user, "Withdrawn from the admin.")
        self.message_user(request, f"Withdrew {len(approved)} approval(s).", messages.WARNING)

    def has_add_permission(self, request):
        return False
