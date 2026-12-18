"""CANVAS_KEEP_USER_DETAILS=false: keep only the Canvas id."""

from io import StringIO
from unittest import mock

from django.contrib.auth import get_user_model
from django.core.management import CommandError, call_command
from django.test import override_settings
from django.urls import reverse

from accounts.views import SESSION_STATE_KEY
from canvasclient import client
from oauth.models import CanvasGrant
from oauth.tests import OAuthFlowTestCase

from .tests import CanvasSignInTests

User = get_user_model()


@override_settings(CANVAS_KEEP_USER_DETAILS=False)
class DiscardedDetailsSignInTests(CanvasSignInTests):
    def sign_in(self):
        self.start()
        self.finish(self.client.session[SESSION_STATE_KEY])
        return User.objects.get(canvas_user_id="99")

    def test_a_successful_callback_creates_the_user(self):
        user = self.sign_in()
        self.assertEqual(user.username, "canvas-99")
        self.assertEqual(user.canvas_name, "")
        self.assertEqual(user.canvas_login_id, "")
        self.assertEqual(user.canvas_avatar_url, "")
        self.assertEqual(user.email, "")
        self.assertEqual(user.display_name, "canvas-99")

    def test_a_missing_profile_still_signs_the_user_in(self):
        # Inherited: with details discarded the token's name isn't kept either.
        user = self.sign_in()
        self.assertEqual(user.canvas_name, "")

    def test_the_profile_is_never_fetched(self):
        self.start()
        state = self.client.session[SESSION_STATE_KEY]
        with mock.patch.object(client, "exchange_code", return_value={
            "access_token": "t", "expires_in": 3600, "user": {"id": 99, "name": "Grace"},
        }), mock.patch.object(client, "get_json") as get_json, \
                mock.patch.object(client, "revoke") as revoke:
            self.client.get(reverse("accounts:canvas_callback"), {"code": "c", "state": state})
        get_json.assert_not_called()
        revoke.assert_called_once_with("t")

    def test_details_kept_earlier_are_cleared_at_sign_in_but_email_is_left(self):
        User.objects.create(
            username="canvas-99", canvas_user_id="99", canvas_name="Grace Hopper",
            canvas_login_id="ghopper", email="mine@example.edu",
        )
        user = self.sign_in()
        self.assertEqual(user.canvas_name, "")
        self.assertEqual(user.canvas_login_id, "")
        self.assertEqual(user.email, "mine@example.edu")

    def test_users_can_give_a_name_and_email(self):
        self.sign_in()
        response = self.client.post(
            reverse("accounts:profile"),
            {"preferred_name": "Grace", "email": "grace@example.edu"},
        )
        self.assertRedirects(response, reverse("accounts:profile"))
        user = User.objects.get(canvas_user_id="99")
        self.assertEqual(user.display_name, "Grace")
        self.assertEqual(user.email, "grace@example.edu")
        self.sign_in()
        self.assertEqual(User.objects.get(canvas_user_id="99").preferred_name, "Grace")

    def test_both_are_optional(self):
        self.sign_in()
        response = self.client.post(reverse("accounts:profile"), {"preferred_name": "", "email": ""})
        self.assertRedirects(response, reverse("accounts:profile"))

    def test_the_header_links_to_the_profile(self):
        self.sign_in()
        response = self.client.get(reverse("registry:app_list"))
        self.assertContains(response, reverse("accounts:profile"))


@override_settings(CANVAS_KEEP_USER_DETAILS=True)
class KeptDetailsProfileTests(CanvasSignInTests):
    def test_the_profile_page_is_not_offered(self):
        self.start()
        self.finish(self.client.session[SESSION_STATE_KEY])
        response = self.client.get(reverse("accounts:profile"))
        self.assertRedirects(response, reverse("registry:app_list"))


class GrantNameTests(OAuthFlowTestCase):
    @override_settings(CANVAS_KEEP_USER_DETAILS=False)
    def test_grants_and_token_responses_carry_no_name(self):
        body = self.issued_token()
        self.assertEqual(CanvasGrant.objects.get().canvas_user_name, "")
        self.assertEqual(body["user"]["name"], "")
        self.assertEqual(body["user"]["id"], 4321)

    def test_the_name_is_kept_by_default(self):
        self.issued_token()
        self.assertEqual(CanvasGrant.objects.get().canvas_user_name, "Ada Lovelace")


class ScrubUserDetailsTests(OAuthFlowTestCase):
    def setUp(self):
        super().setUp()
        self.issued_token()
        self.linked = User.objects.create(
            username="canvas-7", canvas_user_id="7", canvas_name="Grace",
            canvas_login_id="g", canvas_avatar_url="https://x.test/a.png", email="g@x.edu",
        )
        self.staff = User.objects.create(username="admin", email="admin@x.edu", is_staff=True)

    def test_refuses_while_details_are_kept(self):
        with self.assertRaises(CommandError):
            call_command("scrub_user_details", stdout=StringIO())

    @override_settings(CANVAS_KEEP_USER_DETAILS=False)
    def test_clears_linked_accounts_and_grants_only(self):
        call_command("scrub_user_details", stdout=StringIO())
        self.linked.refresh_from_db()
        self.staff.refresh_from_db()
        self.assertEqual(
            (self.linked.canvas_name, self.linked.canvas_login_id,
             self.linked.canvas_avatar_url, self.linked.email),
            ("", "", "", ""),
        )
        self.assertEqual(self.staff.email, "admin@x.edu")
        self.assertEqual(CanvasGrant.objects.get().canvas_user_name, "")

    @override_settings(CANVAS_KEEP_USER_DETAILS=False)
    def test_dry_run_changes_nothing(self):
        call_command("scrub_user_details", "--dry-run", stdout=StringIO())
        self.linked.refresh_from_db()
        self.assertEqual(self.linked.canvas_name, "Grace")
