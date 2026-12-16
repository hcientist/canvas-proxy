from django.contrib import admin
from django.urls import include, path, re_path

from gateway import views as gateway_views
from gateway.downloads import DOWNLOAD_PATH
from oauth import views as oauth_views

urlpatterns = [
    path("admin/", admin.site.urls),
    path("accounts/", include("accounts.urls")),
    path("oauth2/", include("oauth.urls")),
    path(
        ".well-known/oauth-authorization-server",
        oauth_views.metadata,
        name="oauth-metadata",
    ),
    # Canvas SDKs commonly point at /login/oauth2/*; accept those spellings too
    # so an existing client can be repointed by changing only its base URL.
    path("login/oauth2/auth", oauth_views.canvas_style_authorize),
    path("login/oauth2/token", oauth_views.canvas_style_token),
    path("api/", include("gateway.urls")),
    path("ext/", include("gateway.urls_external")),
    # Canvas file downloads live outside /api/, so they are mirrored at the
    # same paths here (/files/1/download, /courses/2/files/1/download, ...).
    re_path(
        rf"^(?P<upstream_path>{DOWNLOAD_PATH})$",
        gateway_views.download_proxy,
        name="canvas-download",
    ),
    path("tokens/", include("oauth.urls_personal")),
    # Dashboard routes are last: they own the remaining namespace.
    path("", include("registry.urls")),
]
