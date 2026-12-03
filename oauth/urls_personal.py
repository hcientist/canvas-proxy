from django.urls import path

from . import personal

app_name = "personal"

urlpatterns = [
    path("", personal.index, name="index"),
    path("new", personal.create, name="create"),
    path("callback", personal.callback, name="callback"),
    path("<uuid:token_id>/revoke", personal.revoke, name="revoke"),
]
