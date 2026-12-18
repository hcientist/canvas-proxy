"""Refresh tokens: per-app opt-in, and the proxy-wide CANVAS_KEEP_REFRESH_TOKENS."""

from io import StringIO
from unittest import mock

from django.core.management import CommandError, call_command
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone

from canvasclient import client
from oauth.models import CANVAS_REVOKE_MARGIN, CanvasGrant, ProxyToken
from registry.forms import ProxyAppForm
from registry.tests import make_app, make_user

from .tests import OAuthFlowTestCase


class RefreshTokenOptInTests(OAuthFlowTestCase):
    def setUp(self):
        super().setUp()
        self.app.wants_refresh_tokens = False
        self.app.save()

    def test_an_app_that_did_not_ask_gets_no_refresh_token(self):
        body = self.issued_token()
        self.assertNotIn("refresh_token", body)
        self.assertIsNone(ProxyToken.objects.get().refresh_token_digest)

    def test_the_canvas_refresh_token_is_still_kept(self):
        self.issued_token()
        self.assertTrue(CanvasGrant.objects.get().refresh_token_encrypted)

    def test_an_app_that_asked_gets_one(self):
        self.app.wants_refresh_tokens = True
        self.app.save()
        self.assertIn("refresh_token", self.issued_token())

    def test_new_registrations_start_unticked(self):
        self.assertFalse(ProxyAppForm().fields["wants_refresh_tokens"].initial)
        self.assertFalse(make_app(self.owner, self.tier, wants_refresh_tokens=False).wants_refresh_tokens)


@override_settings(CANVAS_KEEP_REFRESH_TOKENS=False)
class NoRefreshTokensKeptTests(OAuthFlowTestCase):
    def refresh(self, refresh_token):
        return self.client.post(
            reverse("oauth:token"),
            {
                "grant_type": "refresh_token",
                "client_id": self.app.client_id,
                "client_secret": self.secret,
                "refresh_token": refresh_token,
            },
        )

    def test_the_canvas_refresh_token_is_dropped_on_receipt(self):
        self.issued_token()
        grant = CanvasGrant.objects.get()
        self.assertEqual(grant.refresh_token_encrypted, "")
        self.assertTrue(grant.access_token_encrypted)

    def test_apps_that_asked_still_get_no_refresh_token(self):
        self.assertTrue(self.app.wants_refresh_tokens)
        self.assertNotIn("refresh_token", self.issued_token())

    def test_proxy_tokens_end_before_the_canvas_token(self):
        body = self.issued_token()
        grant = CanvasGrant.objects.get()
        token = ProxyToken.objects.get()
        self.assertLessEqual(
            token.expires_at, grant.access_token_expires_at - CANVAS_REVOKE_MARGIN
        )
        self.assertLessEqual(body["expires_in"], 3600 - CANVAS_REVOKE_MARGIN.total_seconds())

    def test_refresh_tokens_issued_earlier_are_refused(self):
        with self.settings(CANVAS_KEEP_REFRESH_TOKENS=True):
            body = self.issued_token()
        response = self.refresh(body["refresh_token"])
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["error"], "invalid_grant")

    def test_the_gateway_never_tries_to_refresh(self):
        self.issued_token()
        grant = CanvasGrant.objects.get()
        CanvasGrant.objects.update(access_token_expires_at=timezone.now() + timezone.timedelta(seconds=30))
        grant.refresh_from_db()
        with mock.patch.object(client, "refresh_token") as refresh:
            self.assertEqual(grant.usable_access_token(), "canvas-access-token")
        refresh.assert_not_called()

    def test_metadata_stops_advertising_the_refresh_grant(self):
        response = self.client.get("/.well-known/oauth-authorization-server")
        if response.status_code == 200:
            self.assertNotIn("refresh_token", response.json()["grant_types_supported"])

    def test_prune_revokes_grants_as_their_canvas_token_lapses(self):
        self.issued_token()
        later = timezone.now() + timezone.timedelta(minutes=56)
        with mock.patch("django.utils.timezone.now", return_value=later), \
                mock.patch.object(client, "revoke") as canvas_revoke:
            call_command("prune_expired", stdout=StringIO())
        canvas_revoke.assert_called_once_with("canvas-access-token")
        self.assertFalse(CanvasGrant.objects.get().is_active)

    def test_prune_leaves_grants_with_time_left(self):
        self.issued_token()
        with mock.patch.object(client, "revoke") as canvas_revoke:
            call_command("prune_expired", stdout=StringIO())
        canvas_revoke.assert_not_called()
        self.assertTrue(CanvasGrant.objects.get().is_active)

    def test_the_registration_form_explains_refresh_is_unavailable(self):
        help_text = ProxyAppForm().fields["wants_refresh_tokens"].help_text
        self.assertIn("currently keeps no refresh tokens", help_text)
        self.assertIn("recorded", help_text)

    def test_the_form_has_no_note_while_refresh_tokens_are_kept(self):
        with self.settings(CANVAS_KEEP_REFRESH_TOKENS=True):
            help_text = ProxyAppForm().fields["wants_refresh_tokens"].help_text
        self.assertNotIn("currently keeps no refresh tokens", help_text)

    def test_the_app_page_says_the_request_is_not_met(self):
        self.client.force_login(self.owner)
        response = self.client.get(reverse("registry:app_detail", args=[self.app.pk]))
        self.assertContains(response, "keeps no refresh tokens right now")


class DropRefreshTokensCommandTests(OAuthFlowTestCase):
    def test_refuses_while_the_setting_is_on(self):
        with self.assertRaises(CommandError):
            call_command("drop_refresh_tokens", stdout=StringIO())

    @override_settings(CANVAS_KEEP_REFRESH_TOKENS=False)
    def test_drops_refresh_tokens_and_trims_live_tokens(self):
        with self.settings(CANVAS_KEEP_REFRESH_TOKENS=True):
            body = self.issued_token()
        token = ProxyToken.objects.get()
        token.expires_at = timezone.now() + timezone.timedelta(days=7)
        token.save()
        call_command("drop_refresh_tokens", stdout=StringIO())
        grant = CanvasGrant.objects.get()
        token.refresh_from_db()
        self.assertEqual(grant.refresh_token_encrypted, "")
        self.assertTrue(grant.is_active)
        self.assertLessEqual(token.expires_at, grant.access_token_expires_at - CANVAS_REVOKE_MARGIN)
        self.assertIsNone(ProxyToken.lookup_refresh(body["refresh_token"]))

    @override_settings(CANVAS_KEEP_REFRESH_TOKENS=False)
    def test_revokes_grants_whose_access_token_already_lapsed(self):
        with self.settings(CANVAS_KEEP_REFRESH_TOKENS=True):
            self.issued_token()
        CanvasGrant.objects.update(access_token_expires_at=timezone.now() - timezone.timedelta(minutes=1))
        with mock.patch.object(
            client, "refresh_token", return_value={"access_token": "fresh", "expires_in": 3600}
        ), mock.patch.object(client, "revoke") as canvas_revoke:
            call_command("drop_refresh_tokens", stdout=StringIO())
        canvas_revoke.assert_called_once_with("fresh")
        self.assertFalse(CanvasGrant.objects.get().is_active)

    @override_settings(CANVAS_KEEP_REFRESH_TOKENS=False)
    def test_dry_run_changes_nothing(self):
        with self.settings(CANVAS_KEEP_REFRESH_TOKENS=True):
            self.issued_token()
        call_command("drop_refresh_tokens", "--dry-run", stdout=StringIO())
        self.assertTrue(CanvasGrant.objects.get().refresh_token_encrypted)
