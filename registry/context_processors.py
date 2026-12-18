from django.conf import settings

from .models import AppStatus, ProxyApp


def site(request):
    context = {
        "proxy_base_url": settings.PROXY_BASE_URL,
        "canvas_base_url": settings.CANVAS_BASE_URL,
        "pending_review_count": 0,
        "keep_user_details": settings.CANVAS_KEEP_USER_DETAILS,
    }
    user = getattr(request, "user", None)
    if user is not None and user.is_authenticated and user.is_staff:
        from oauth.models import PersonalTokenAccess

        context["pending_review_count"] = (
            ProxyApp.objects.filter(status=AppStatus.PENDING).count()
            + PersonalTokenAccess.objects.filter(
                status=PersonalTokenAccess.Status.PENDING
            ).count()
        )
    return context
