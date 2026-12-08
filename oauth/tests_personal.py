import re
from io import StringIO
from unittest import mock
from urllib.parse import urlsplit

from django.core.cache import cache
from django.core.management import call_command
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from canvasclient import client
from gateway.tests import FakeUpstream
from oauth.models import (
    AuthorizationRequest,
    CanvasGrant,
    PersonalTokenAccess,
    ProxyToken,
)
from registry.models import ProxyApp
from registry.tests import make_tier, make_user

from .tests import CANVAS, CANVAS_TOKEN_PAYLOAD, PROXY

TOKEN_RE = re.compile(r'<div class="secret">([^<]+)</div>')


@override_settings(CANVAS_BASE_URL=CANVAS, PROXY_BASE_URL=PROXY)
class PersonalTokenTestCase(TestCase):
    def setUp(self):
        cache.clear()
        self.tier = make_tier()
        self.user = make_user("ada", canvas_user_id="4321")
        self.client.force_login(self.user)

    def request_token(self, label="grading script", lifetime=8 * 3600, payload=None):
        """Run the whole flow; return the final response."""
        response = self.client.post(
            reverse("personal:create"),
            {"label": label, "tier": self.tier.pk, "lifetime": lifetime},
        )
        self.assertEqual(response.status_code, 302)
        self.client.get(response["Location"])
        auth_request = AuthorizationRequest.objects.latest("created_at")
        self.client.post(
            reverse("oauth:confirm", args=[auth_request.id]), {"decision": "allow"}
        )
        # A repeat authorization revokes the grant's previous Canvas token.
        with mock.patch.object(
            client, "exchange_code", return_value=payload or dict(CANVAS_TOKEN_PAYLOAD)
        ), mock.patch.object(client, "revoke"):
            response = self.client.get(
                reverse("accounts:canvas_callback"),
                {"code": "canvas-code", "state": auth_request.proxy_state},
            )
        callback = urlsplit(response["Location"])
        self.assertEqual(f"{callback.scheme}://{callback.netloc}", PROXY)
        return self.client.get(f"{callback.path}?{callback.query}")

    def raw_token(self, response):
        return TOKEN_RE.search(response.content.decode()).group(1)


class PersonalTokenFlowTests(PersonalTokenTestCase):
    def test_the_flow_ends_with_a_token_shown_once(self):
        response = self.request_token()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Cache-Control"], "no-store")
        raw = self.raw_token(response)

        token = ProxyToken.lookup_access(raw)
        self.assertEqual(token.label, "grading script")
        self.assertIsNone(token.refresh_token_digest)
        self.assertEqual(token.refresh_expires_at, token.expires_at)
        self.assertAlmostEqual(
            (token.expires_at - timezone.now()).total_seconds(), 8 * 3600, delta=60
        )

    def test_the_token_reaches_canvas_through_the_gateway(self):
        raw = self.raw_token(self.request_token())
        with mock.patch(
            "gateway.views.requests.request", return_value=FakeUpstream()
        ) as upstream:
            response = self.client.get(
                "/api/v1/courses", HTTP_AUTHORIZATION=f"Bearer {raw}"
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            upstream.call_args.kwargs["headers"]["Authorization"],
            "Bearer canvas-access-token",
        )

    def test_one_builtin_app_per_tier_is_reused(self):
        self.request_token()
        self.request_token(label="second")
        app = ProxyApp.objects.get(is_personal=True)
        self.assertEqual(app.tier, self.tier)
        self.assertTrue(app.is_public_client)
        self.assertFalse(app.owner.is_active)
        self.assertEqual(app.redirect_uris, [f"{PROXY}{reverse('personal:callback')}"])
        self.assertEqual(CanvasGrant.objects.filter(app=app).count(), 1)

    def test_consent_screen_says_it_is_a_personal_token(self):
        response = self.client.post(
            reverse("personal:create"),
            {"label": "x", "tier": self.tier.pk, "lifetime": 8 * 3600},
        )
        response = self.client.get(response["Location"])
        self.assertContains(response, "A personal token for your own scripts")
        self.assertNotContains(response, "Registered by")

    def test_lifetimes_above_the_maximum_are_not_offered(self):
        with self.settings(PERSONAL_TOKEN_MAX_TTL=24 * 3600):
            response = self.client.post(
                reverse("personal:create"),
                {"label": "x", "tier": self.tier.pk, "lifetime": 7 * 24 * 3600},
            )
        self.assertEqual(response.status_code, 400)

    def test_tiers_closed_to_new_apps_are_not_offered(self):
        self.tier.accepts_new_apps = False
        self.tier.save()
        response = self.client.post(
            reverse("personal:create"),
            {"label": "x", "tier": self.tier.pk, "lifetime": 8 * 3600},
        )
        self.assertEqual(response.status_code, 400)

    def test_account_without_canvas_link_cannot_create(self):
        self.client.force_login(make_user("staff"))
        response = self.client.post(
            reverse("personal:create"),
            {"label": "x", "tier": self.tier.pk, "lifetime": 8 * 3600},
        )
        self.assertRedirects(response, reverse("personal:index"))
        self.assertFalse(ProxyApp.objects.filter(is_personal=True).exists())


class PersonalTokenCallbackTests(PersonalTokenTestCase):
    def test_a_different_canvas_account_gets_no_token(self):
        payload = dict(CANVAS_TOKEN_PAYLOAD, user={"id": 9999, "name": "Someone Else"})
        response = self.request_token(payload=payload)
        self.assertRedirects(response, reverse("personal:index"))
        self.assertFalse(ProxyToken.objects.exists())

    def test_a_callback_not_started_in_this_session_is_refused(self):
        response = self.client.get(
            reverse("personal:callback"), {"code": "c", "state": "forged"}
        )
        self.assertRedirects(response, reverse("personal:index"))
        self.assertFalse(ProxyToken.objects.exists())

    def test_the_callback_cannot_be_replayed(self):
        response = self.client.post(
            reverse("personal:create"),
            {"label": "x", "tier": self.tier.pk, "lifetime": 8 * 3600},
        )
        self.client.get(response["Location"])
        auth_request = AuthorizationRequest.objects.latest("created_at")
        self.client.post(
            reverse("oauth:confirm", args=[auth_request.id]), {"decision": "allow"}
        )
        with mock.patch.object(
            client, "exchange_code", return_value=dict(CANVAS_TOKEN_PAYLOAD)
        ):
            response = self.client.get(
                reverse("accounts:canvas_callback"),
                {"code": "canvas-code", "state": auth_request.proxy_state},
            )
        callback = urlsplit(response["Location"])
        first = self.client.get(f"{callback.path}?{callback.query}")
        second = self.client.get(f"{callback.path}?{callback.query}")
        self.assertEqual(first.status_code, 200)
        self.assertRedirects(second, reverse("personal:index"))
        self.assertEqual(ProxyToken.objects.count(), 1)


class PersonalTokenListTests(PersonalTokenTestCase):
    def test_the_list_shows_only_your_live_tokens(self):
        self.request_token(label="mine")
        other = make_user("bob", canvas_user_id="5555")
        self.client.force_login(other)
        self.request_token(
            label="bobs",
            payload=dict(CANVAS_TOKEN_PAYLOAD, user={"id": 5555, "name": "Bob"}),
        )
        response = self.client.get(reverse("personal:index"))
        self.assertContains(response, "bobs")
        self.assertNotContains(response, "mine")

    def test_revoking_the_last_token_revokes_the_canvas_grant(self):
        self.request_token()
        token = ProxyToken.objects.get()
        with mock.patch.object(client, "revoke") as canvas_revoke:
            self.client.post(reverse("personal:revoke", args=[token.pk]))
        canvas_revoke.assert_called_once_with("canvas-access-token")
        token.grant.refresh_from_db()
        self.assertFalse(token.grant.is_active)

    def test_revoking_one_of_two_keeps_the_grant(self):
        self.request_token(label="a")
        self.request_token(label="b")
        token = ProxyToken.objects.get(label="a")
        with mock.patch.object(client, "revoke") as canvas_revoke:
            self.client.post(reverse("personal:revoke", args=[token.pk]))
        canvas_revoke.assert_not_called()
        self.assertTrue(ProxyToken.objects.get(label="b").is_live)

    def test_you_cannot_revoke_someone_elses_token(self):
        self.request_token()
        token = ProxyToken.objects.get()
        self.client.force_login(make_user("bob", canvas_user_id="5555"))
        response = self.client.post(reverse("personal:revoke", args=[token.pk]))
        self.assertEqual(response.status_code, 404)
        token.refresh_from_db()
        self.assertIsNone(token.revoked_at)

    def test_prune_revokes_the_grant_once_its_tokens_lapse(self):
        self.request_token()
        token = ProxyToken.objects.get()
        later = timezone.now() + timezone.timedelta(hours=9)
        CanvasGrant.objects.update(created_at=timezone.now() - timezone.timedelta(days=1))
        with mock.patch("django.utils.timezone.now", return_value=later), \
                mock.patch.object(client, "revoke"):
            call_command("prune_expired", stdout=StringIO())
        token.grant.refresh_from_db()
        self.assertFalse(token.grant.is_active)


class PersonalTokenApprovalTests(PersonalTokenTestCase):
    def setUp(self):
        super().setUp()
        self.tier.personal_tokens_need_approval = True
        self.tier.save()

    def post_create(self, **extra):
        data = {"label": "x", "tier": self.tier.pk, "lifetime": 8 * 3600}
        data.update(extra)
        return self.client.post(reverse("personal:create"), data)

    def test_a_gated_tier_files_a_request_instead_of_starting_the_flow(self):
        response = self.post_create(reason="grading my sections")
        self.assertRedirects(response, reverse("personal:index"))
        access = PersonalTokenAccess.objects.get()
        self.assertEqual(access.status, PersonalTokenAccess.Status.PENDING)
        self.assertEqual(access.reason, "grading my sections")
        self.assertFalse(AuthorizationRequest.objects.exists())

    def test_a_reason_is_required(self):
        response = self.post_create()
        self.assertEqual(response.status_code, 400)
        self.assertFalse(PersonalTokenAccess.objects.exists())

    def test_asking_twice_while_pending_is_refused(self):
        self.post_create(reason="r")
        response = self.post_create(reason="again")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(PersonalTokenAccess.objects.get().reason, "r")

    def test_once_approved_the_flow_issues_a_token(self):
        self.post_create(reason="r")
        PersonalTokenAccess.objects.get().approve(make_user("admin", is_staff=True))
        raw = self.raw_token(self.request_token())
        self.assertTrue(ProxyToken.lookup_access(raw).is_live)

    def test_staff_need_no_approval(self):
        self.user.is_staff = True
        self.user.save()
        raw = self.raw_token(self.request_token())
        self.assertTrue(ProxyToken.lookup_access(raw).is_live)
        self.assertFalse(PersonalTokenAccess.objects.exists())

    def test_approval_withdrawn_mid_flow_yields_no_token(self):
        self.post_create(reason="r")
        access = PersonalTokenAccess.objects.get()
        access.approve(make_user("admin", is_staff=True))
        response = self.post_create()
        self.client.get(response["Location"])
        auth_request = AuthorizationRequest.objects.latest("created_at")
        self.client.post(
            reverse("oauth:confirm", args=[auth_request.id]), {"decision": "allow"}
        )
        with mock.patch.object(
            client, "exchange_code", return_value=dict(CANVAS_TOKEN_PAYLOAD)
        ):
            response = self.client.get(
                reverse("accounts:canvas_callback"),
                {"code": "canvas-code", "state": auth_request.proxy_state},
            )
        access.reject(make_user("admin2", is_staff=True))
        callback = urlsplit(response["Location"])
        response = self.client.get(f"{callback.path}?{callback.query}")
        self.assertRedirects(response, reverse("personal:index"))
        self.assertFalse(ProxyToken.objects.exists())

    def test_withdrawing_approval_revokes_live_tokens(self):
        self.post_create(reason="r")
        access = PersonalTokenAccess.objects.get()
        access.approve(make_user("admin", is_staff=True))
        self.request_token()
        with mock.patch.object(client, "revoke") as canvas_revoke:
            access.revoke(make_user("admin2", is_staff=True))
        canvas_revoke.assert_called_once()
        self.assertFalse(ProxyToken.objects.get().is_live)
        self.assertFalse(CanvasGrant.objects.get().is_active)

    def test_asking_again_after_rejection_reopens_the_request(self):
        self.post_create(reason="first")
        PersonalTokenAccess.objects.get().reject(make_user("admin", is_staff=True), "no")
        self.post_create(reason="second")
        access = PersonalTokenAccess.objects.get()
        self.assertEqual(access.status, PersonalTokenAccess.Status.PENDING)
        self.assertEqual(access.reason, "second")
        self.assertEqual(access.notes, "")

    def test_ungated_tiers_are_unaffected(self):
        open_tier = make_tier(slug="read_only", name="Open")
        response = self.client.post(
            reverse("personal:create"),
            {"label": "x", "tier": open_tier.pk, "lifetime": 8 * 3600},
        )
        self.assertTrue(response["Location"].startswith(reverse("oauth:authorize")))


class PersonalTokenReviewTests(PersonalTokenTestCase):
    def setUp(self):
        super().setUp()
        self.tier.personal_tokens_need_approval = True
        self.tier.save()
        self.access = PersonalTokenAccess.objects.create(
            user=self.user, tier=self.tier, reason="grading"
        )
        self.staff = make_user("admin", is_staff=True)

    def test_staff_see_requests_in_the_review_queue(self):
        self.client.force_login(self.staff)
        response = self.client.get(reverse("registry:review_queue"))
        self.assertContains(response, "grading")
        self.assertContains(response, "Review (1)")

    def test_staff_approve_from_the_queue(self):
        self.client.force_login(self.staff)
        self.client.post(
            reverse("registry:review_personal_access", args=[self.access.pk]),
            {"decision": "approve", "notes": "ok"},
        )
        self.access.refresh_from_db()
        self.assertEqual(self.access.status, PersonalTokenAccess.Status.APPROVED)
        self.assertEqual(self.access.decided_by, self.staff)

    def test_non_staff_cannot_decide(self):
        response = self.client.post(
            reverse("registry:review_personal_access", args=[self.access.pk]),
            {"decision": "approve"},
        )
        self.assertEqual(response.status_code, 302)
        self.access.refresh_from_db()
        self.assertEqual(self.access.status, PersonalTokenAccess.Status.PENDING)

    def test_the_user_sees_their_request_status(self):
        response = self.client.get(reverse("personal:index"))
        self.assertContains(response, "Pending")
        self.assertContains(response, "(needs approval)")
