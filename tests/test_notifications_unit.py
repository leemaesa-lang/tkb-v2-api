"""Fake-DB unit tests for dashboard-published coupon notification events."""

import json
import os
import sys
from datetime import datetime
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(ROOT / "tests"))
from test_services_unit import (  # noqa: E402
    TEST_SECRET, _decode_jwt_segment, _handler, _jwt, _load_module,
)


class NotificationApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.consumer = _load_module("consumer_notifications_unit", "consumer/server.py")
        cls.dashboard = _load_module(
            "dashboard_notifications_unit", "dashboard/server.py",
            env_path="/opt/tkb-v2/dashboard/.env",
        )

    def _dashboard_token(self, scopes, stores=("store-one",)):
        return _jwt({
            "role": "dashboard_admin", "scope": list(scopes),
            "store_public_ids": list(stores), "sub": "dashboard-unit",
            "exp": int(__import__("time").time()) + 300,
        })

    def _consumer_token(self, consumer_ref="consumer-one"):
        return _jwt({
            "role": "consumer", "consumer_ref": consumer_ref,
            "exp": int(__import__("time").time()) + 300,
        })

    def _dashboard_post(self, body, *, token=None, key="notify-key"):
        encoded = json.dumps(body, ensure_ascii=False).encode("utf-8")
        return _handler(
            self.dashboard.Handler, "/api/v1/dashboard/notification-events",
            {"Authorization": "Bearer " + (token or self._dashboard_token(["notification_events:write"])),
             "Content-Length": str(len(encoded)), "Idempotency-Key": key}, encoded,
        )

    def _valid_body(self, **overrides):
        return {
            "storePublicId": "store-one", "couponPublicId": "123e4567-e89b-12d3-a456-426614174001",
            "title": "쿠폰 안내", "body": "새 쿠폰이 도착했습니다.",
            "startsAt": "2027-01-01T09:00:00+09:00",
            "expiresAt": "2027-01-02T09:00:00+09:00",
            **overrides,
        }

    def test_dashboard_token_issuance_includes_notification_scopes(self):
        issued = self.dashboard._dashboard_issue_token(TEST_SECRET, ["store-one"], now=1000)
        claims = _decode_jwt_segment(issued["accessToken"].split(".")[1])
        self.assertIn("notification_events:read", claims["scope"])
        self.assertIn("notification_events:write", claims["scope"])
        self.assertEqual(claims["store_public_ids"], ["store-one"])
        self.assertEqual(issued["storePublicIds"], ["store-one"])

    def test_dashboard_notification_scope_is_required_before_database_access(self):
        for method, path in (
            ("get", "/api/v1/dashboard/notification-events"),
            ("post", "/api/v1/dashboard/notification-events"),
        ):
            with self.subTest(method=method):
                handler = _handler(
                    self.dashboard.Handler, path,
                    {"Authorization": "Bearer " + self._dashboard_token(["coupon_aggregate:read"]),
                     "Content-Length": "2", "Idempotency-Key": "x"}, b"{}",
                )
                with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
                    with patch.object(self.dashboard, "_dashboard_db_connect") as database:
                        getattr(handler, "do_" + method.upper())()
                self.assertEqual(handler.responses[0][0], 403)
                database.assert_not_called()

    def test_dashboard_get_is_limited_to_token_store_allowlist_and_hides_expired(self):
        token = self._dashboard_token(["notification_events:read"], stores=("store-one", "store-two"))
        cursor = Mock()
        cursor.fetchall.return_value = [{
            "event_uuid": "123e4567-e89b-12d3-a456-426614174002", "store_public_id": "store-one",
            "coupon_public_id": "coupon-one", "title": "title", "body": "message",
            "starts_at": datetime(2027, 1, 1, 0, 0), "expires_at": datetime(2027, 1, 3, 0, 0),
            "created_at": datetime(2027, 1, 1, 0, 0),
        }]
        connection = Mock(); connection.cursor.return_value = cursor
        handler = _handler(
            self.dashboard.Handler, "/api/v1/dashboard/notification-events",
            {"Authorization": "Bearer " + token},
        )
        with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.dashboard, "_dashboard_db_connect", return_value=connection):
                handler.do_GET()
        self.assertEqual(handler.responses[0][0], 200)
        self.assertEqual(handler.responses[0][1]["events"][0]["storePublicId"], "store-one")
        sql, params = cursor.execute.call_args_list[1].args
        self.assertIn("store_public_id IN", sql)
        self.assertIn("expires_at > UTC_TIMESTAMP(6)", sql)
        self.assertEqual(params, ("store-one", "store-two"))
        connection.commit.assert_called_once()

    def test_dashboard_post_validates_scope_allowlist_and_published_coupon_expiry(self):
        unlisted = self._dashboard_post(self._valid_body(storePublicId="other-store"))
        with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.dashboard, "_dashboard_db_connect") as database:
                unlisted.do_POST()
        self.assertEqual(unlisted.responses[0][0], 403)
        database.assert_not_called()

        invalid_time = self._dashboard_post(self._valid_body(startsAt="2027-01-01T09:00:00"))
        with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.dashboard, "_dashboard_db_connect") as database:
                invalid_time.do_POST()
        self.assertEqual(invalid_time.responses[0][0], 400)
        database.assert_not_called()

        cursor = Mock()
        cursor.fetchone.side_effect = [None, {
            "coupon_public_id": "123e4567-e89b-12d3-a456-426614174001",
            "expires_at": datetime(2027, 1, 2, 0, 0),
            "target_region_codes": '["1168010100"]',
        }]
        connection = Mock(); connection.cursor.return_value = cursor
        body = self._valid_body(expiresAt="2027-01-02T09:00:00+09:00")
        handler = self._dashboard_post(body)
        with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.dashboard, "_dashboard_db_connect", return_value=connection):
                with patch.object(self.dashboard.uuid, "uuid4", return_value=__import__("uuid").UUID("123e4567-e89b-12d3-a456-426614174003")):
                    handler.do_POST()
        self.assertEqual(handler.responses[0][0], 201)
        inserts = [call for call in cursor.execute.call_args_list if "INSERT INTO coupon_notification_events" in call.args[0]]
        self.assertEqual(len(inserts), 1)
        self.assertEqual(json.loads(inserts[0].args[1][7]), ["1168010100"])
        self.assertEqual(inserts[0].args[1][-1], "dashboard-unit")
        connection.commit.assert_called_once()

    def test_dashboard_post_idempotent_replay_and_payload_conflict(self):
        prior = {
            "event_uuid": "123e4567-e89b-12d3-a456-426614174004", "store_public_id": "store-one",
            "coupon_public_id": "123e4567-e89b-12d3-a456-426614174001", "title": "쿠폰 안내",
            "body": "새 쿠폰이 도착했습니다.", "starts_at": datetime(2027, 1, 1, 0, 0),
            "expires_at": datetime(2027, 1, 2, 0, 0), "created_at": datetime(2027, 1, 1, 0, 1),
        }
        for payload, expected in ((self._valid_body(), 200), (self._valid_body(title="다른 제목"), 409)):
            cursor = Mock(); cursor.fetchone.side_effect = [prior]
            connection = Mock(); connection.cursor.return_value = cursor
            handler = self._dashboard_post(payload)
            with patch.dict(os.environ, {"DASHBOARD_JWT_SECRET": TEST_SECRET}, clear=False):
                with patch.object(self.dashboard, "_dashboard_db_connect", return_value=connection):
                    handler.do_POST()
            self.assertEqual(handler.responses[0][0], expected)
            self.assertEqual(cursor.execute.call_count, 2)  # purge and idempotency lookup only
            if expected == 200:
                self.assertEqual(handler.responses[0][1]["event"]["id"], prior["event_uuid"])

    def test_consumer_notifications_require_consumer_bearer_and_region(self):
        handler = _handler(self.consumer.Handler, "/api/v1/consumer/notifications?region_codes=1168010100")
        with patch.object(self.consumer, "db") as database:
            handler.do_GET()
        self.assertEqual(handler.responses[0][0], 401)
        database.assert_not_called()

        admin = _jwt({"role": "dashboard_admin", "exp": int(__import__("time").time()) + 300})
        handler = _handler(
            self.consumer.Handler, "/api/v1/consumer/notifications?region_codes=1168010100",
            {"Authorization": "Bearer " + admin},
        )
        with patch.dict(os.environ, {"CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.consumer, "db") as database:
                handler.do_GET()
        self.assertEqual(handler.responses[0][0], 401)
        database.assert_not_called()

        invalid = _handler(
            self.consumer.Handler, "/api/v1/consumer/notifications?region_codes=1168010100,1168010100",
            {"Authorization": "Bearer " + self._consumer_token()},
        )
        with patch.dict(os.environ, {"CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.consumer, "db") as database:
                invalid.do_GET()
        self.assertEqual(invalid.responses[0][0], 400)
        database.assert_not_called()

    def test_consumer_region_expansion_filters_unread_events_without_pii(self):
        region = "1168010100"
        expanded = self.consumer.expand_region_filter([region])
        related_target = next((code for code in expanded if code != region), region)
        cursor = Mock()
        cursor.fetchall.return_value = [
            {
                "event_uuid": "123e4567-e89b-12d3-a456-426614174010", "coupon_public_id": "coupon-related",
                "title": "근처 쿠폰", "body": "사용해 보세요", "created_at": datetime(2027, 1, 1, 1, 0),
                "expires_at": datetime(2027, 1, 3, 0, 0), "target_region_codes": json.dumps([related_target]),
            },
            {
                "event_uuid": "123e4567-e89b-12d3-a456-426614174011", "coupon_public_id": "coupon-other",
                "title": "다른 지역", "body": "다른 내용", "created_at": datetime(2027, 1, 1, 1, 0),
                "expires_at": datetime(2027, 1, 3, 0, 0), "target_region_codes": '["1111010100"]',
            },
        ]
        connection = Mock(); connection.cursor.return_value = cursor
        handler = _handler(
            self.consumer.Handler, f"/api/v1/consumer/notifications?region_codes={region}",
            {"Authorization": "Bearer " + self._consumer_token("consumer-a")},
        )
        with patch.dict(os.environ, {"CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.consumer, "db", return_value=connection):
                handler.do_GET()
        status, payload = handler.responses[0]
        self.assertEqual(status, 200)
        self.assertEqual(payload["unreadCount"], 1)
        self.assertEqual(payload["notifications"][0]["couponPublicId"], "coupon-related")
        self.assertEqual(payload["notifications"][0]["kind"], "coupon")
        self.assertNotIn("consumer_ref", payload["notifications"][0])
        sql, params = cursor.execute.call_args_list[1].args
        self.assertIn("NOT EXISTS", sql)
        self.assertIn("r.consumer_ref=%s", sql)
        self.assertEqual(params, ("consumer-a",))

    def test_consumer_open_and_single_delete_write_only_the_actor_receipt(self):
        event_uuid = "123e4567-e89b-12d3-a456-426614174020"
        for action, expected in (("open", {"opened": True, "couponPublicId": "coupon-one"}),
                                 ("delete", {"deleted": True})):
            cursor = Mock()
            cursor.fetchone.side_effect = [
                {"event_uuid": event_uuid, "coupon_public_id": "coupon-one"}, None,
            ]
            connection = Mock(); connection.cursor.return_value = cursor
            path = (f"/api/v1/consumer/notifications/{event_uuid}/open" if action == "open"
                    else f"/api/v1/consumer/notifications/{event_uuid}")
            handler = _handler(
                self.consumer.Handler, path,
                {"Authorization": "Bearer " + self._consumer_token("consumer-a")},
            )
            with patch.dict(os.environ, {"CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
                with patch.object(self.consumer, "db", return_value=connection):
                    if action == "open":
                        handler.do_POST()
                    else:
                        handler.do_DELETE()
            self.assertEqual(handler.responses[0], (200, expected))
            writes = [call for call in cursor.execute.call_args_list if "INSERT INTO coupon_notification_receipts" in call.args[0]]
            self.assertEqual(len(writes), 1)
            self.assertEqual(writes[0].args[1][1], "consumer-a")

    def test_consumer_delete_all_is_actor_scoped_and_preserves_opened_tombstones(self):
        cursor = Mock(); connection = Mock(); connection.cursor.return_value = cursor
        handler = _handler(
            self.consumer.Handler, "/api/v1/consumer/notifications",
            {"Authorization": "Bearer " + self._consumer_token("consumer-b")},
        )
        with patch.dict(os.environ, {"CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.consumer, "db", return_value=connection):
                handler.do_DELETE()
        self.assertEqual(handler.responses[0], (200, {"deleted": True}))
        sql, params = cursor.execute.call_args_list[1].args
        self.assertIn("ON DUPLICATE KEY UPDATE disposition=IF(disposition='opened','opened','deleted')", sql)
        self.assertEqual(params, ("consumer-b",))

    def test_consumer_expiry_is_purged_and_filtered_immediately(self):
        cursor = Mock(); cursor.fetchall.return_value = []
        connection = Mock(); connection.cursor.return_value = cursor
        handler = _handler(
            self.consumer.Handler, "/api/v1/consumer/notifications?region_codes=1168010100",
            {"Authorization": "Bearer " + self._consumer_token()},
        )
        with patch.dict(os.environ, {"CONSUMER_JWT_SECRET": TEST_SECRET}, clear=False):
            with patch.object(self.consumer, "db", return_value=connection):
                handler.do_GET()
        self.assertEqual(handler.responses[0], (200, {"notifications": [], "unreadCount": 0}))
        statements = [call.args[0] for call in cursor.execute.call_args_list]
        self.assertIn("DELETE FROM coupon_notification_events WHERE expires_at <= UTC_TIMESTAMP(6)", statements[0])
        self.assertIn("starts_at <= UTC_TIMESTAMP(6)", statements[1])
        self.assertIn("expires_at > UTC_TIMESTAMP(6)", statements[1])


if __name__ == "__main__":
    unittest.main()
