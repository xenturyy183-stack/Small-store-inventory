import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from werkzeug.security import generate_password_hash

import app as inventory_app


class MobileApiTests(unittest.TestCase):
    def setUp(self):
        file_descriptor, self.database_path = tempfile.mkstemp(suffix=".sqlite3")
        os.close(file_descriptor)
        self.original_database = inventory_app.app.config["DATABASE"]
        self.original_testing = inventory_app.app.config["TESTING"]
        self.original_mobile_app_file = inventory_app.MOBILE_APP_FILE
        inventory_app.app.config.update(
            DATABASE=self.database_path,
            TESTING=True,
        )
        inventory_app.init_db()

        connection = sqlite3.connect(self.database_path)
        try:
            self.owner_id = connection.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                ("mobile-owner", generate_password_hash("test-password")),
            ).lastrowid
            other_id = connection.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                ("mobile-other", generate_password_hash("test-password")),
            ).lastrowid
            connection.executemany(
                """
                INSERT INTO items (
                    user_id, name, category, quantity, reorder_level,
                    item_code, unit_cost, price
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (self.owner_id, "Apples", "Produce", 12, 4, "SKU-100001", 1, 2),
                    (other_id, "Private item", "Other", 9, 2, "SKU-100002", 3, 5),
                ],
            )
            connection.commit()
        finally:
            connection.close()

        self.client = inventory_app.app.test_client()

    def tearDown(self):
        inventory_app.app.config.update(
            DATABASE=self.original_database,
            TESTING=self.original_testing,
        )
        inventory_app.MOBILE_APP_FILE = self.original_mobile_app_file
        if os.path.exists(self.database_path):
            os.unlink(self.database_path)

    def login(self, username="mobile-owner", password="test-password"):
        response = self.client.post(
            "/api/login",
            json={"username": username, "password": password},
        )
        self.assertEqual(response.status_code, 200)
        return response.json["access_token"]

    def authorized(self, token=None):
        return {"Authorization": f"Bearer {token or self.login()}"}

    def test_mobile_login_returns_short_lived_bearer_token(self):
        response = self.client.post(
            "/api/login",
            json={"username": "mobile-owner", "password": "test-password"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["token_type"], "Bearer")
        self.assertEqual(
            response.json["expires_in"],
            inventory_app.API_TOKEN_MAX_AGE_SECONDS,
        )
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_items_endpoint_requires_token_and_is_scoped_to_account(self):
        self.assertEqual(self.client.get("/api/items").status_code, 401)

        response = self.client.get(
            "/api/items",
            headers={"Authorization": f"Bearer {self.login()}"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.json["items"]), 1)
        self.assertEqual(response.json["items"][0]["name"], "Apples")
        self.assertEqual(response.json["summary"]["total_units"], 12)
        self.assertEqual(response.json["summary"]["reorder_count"], 0)
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_mobile_registration_validates_and_returns_token(self):
        response = self.client.post(
            "/api/register",
            json={"username": "new_mobile_user", "password": "valid-password"},
        )
        duplicate = self.client.post(
            "/api/register",
            json={"username": "new_mobile_user", "password": "valid-password"},
        )

        self.assertEqual(response.status_code, 201)
        self.assertTrue(response.json["access_token"])
        self.assertEqual(duplicate.status_code, 409)

    def test_mobile_item_create_update_delete_records_stock_movements(self):
        headers = self.authorized()
        created = self.client.post(
            "/api/items",
            headers=headers,
            json={
                "name": "  pears",
                "category": "fruit",
                "quantity": 8,
                "reorder_level": 3,
                "unit_cost": 1.25,
                "price": 2.5,
            },
        )
        self.assertEqual(created.status_code, 201)
        item = created.json["item"]
        self.assertEqual(item["name"], "Pears")
        self.assertEqual(item["item_code"], "SKU-000003")

        updated = self.client.put(
            f"/api/items/{item['id']}",
            headers=headers,
            json={
                "name": "Pears",
                "category": "Fruit",
                "quantity": 5,
                "reorder_level": 3,
                "unit_cost": 1.25,
                "price": 2.5,
            },
        )
        self.assertEqual(updated.status_code, 200)
        self.assertEqual(updated.json["item"]["quantity"], 5)

        movements = self.client.get("/api/movements", headers=headers)
        self.assertEqual(movements.status_code, 200)
        self.assertEqual(movements.json["movements"][0]["quantity_change"], -3)

        deleted = self.client.delete(f"/api/items/{item['id']}", headers=headers)
        self.assertEqual(deleted.status_code, 204)
        self.assertEqual(
            self.client.delete(f"/api/items/{item['id']}", headers=headers).status_code,
            404,
        )

    def test_mobile_items_validate_and_prevent_cross_account_changes(self):
        owner_headers = self.authorized()
        invalid = self.client.post(
            "/api/items",
            headers=owner_headers,
            json={
                "name": "Invalid",
                "category": "Other",
                "quantity": True,
                "reorder_level": 2,
                "unit_cost": None,
                "price": 3,
            },
        )
        self.assertEqual(invalid.status_code, 400)

        other_token = self.login("mobile-other")
        cross_account_delete = self.client.delete(
            "/api/items/1",
            headers=self.authorized(other_token),
        )
        self.assertEqual(cross_account_delete.status_code, 404)

    def test_mobile_snapshot_and_valuation_are_account_scoped(self):
        headers = self.authorized()
        saved = self.client.post("/api/snapshots", headers=headers)
        self.assertEqual(saved.status_code, 201)
        snapshot_id = saved.json["snapshot"]["id"]

        detail = self.client.get(f"/api/snapshots/{snapshot_id}", headers=headers)
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.json["snapshot"]["product_count"], 1)
        self.assertEqual(len(detail.json["items"]), 1)
        snapshot_export = self.client.get(
            f"/api/snapshots/{snapshot_id}/export",
            headers=headers,
        )
        self.assertEqual(snapshot_export.status_code, 200)
        self.assertIn(
            "inventory-snapshot",
            snapshot_export.headers["Content-Disposition"],
        )

        valuation = self.client.get("/api/valuation", headers=headers)
        self.assertEqual(valuation.status_code, 200)
        self.assertEqual(valuation.json["totals"]["total_units"], 12)
        self.assertEqual(valuation.json["totals"]["total_value"], 12)

        other_headers = self.authorized(self.login("mobile-other"))
        self.assertEqual(
            self.client.get(
                f"/api/snapshots/{snapshot_id}",
                headers=other_headers,
            ).status_code,
            404,
        )

    def test_mobile_import_and_export_csv(self):
        headers = self.authorized()
        imported = self.client.post(
            "/api/import",
            headers=headers,
            data={
                "file": (
                    __import__("io").BytesIO(
                        b"name,category,quantity,price,reorder_level,unit_cost\n"
                        b"Apples,Produce,15,2.5,4,1\n"
                        b"Bananas,Produce,6,1.5,3,0.5\n"
                    ),
                    "stock.csv",
                )
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(imported.status_code, 200)
        self.assertEqual(imported.json, {"added": 1, "updated": 1})

        export = self.client.get("/api/export/inventory", headers=headers)
        self.assertEqual(export.status_code, 200)
        self.assertIn("inventory.csv", export.headers["Content-Disposition"])
        self.assertIn(b"Bananas", export.data)

    def test_mobile_login_rejects_invalid_credentials_and_non_json(self):
        invalid_credentials = self.client.post(
            "/api/login",
            json={"username": "mobile-owner", "password": "wrong-password"},
        )
        non_json = self.client.post(
            "/api/login",
            data={"username": "mobile-owner", "password": "test-password"},
        )

        self.assertEqual(invalid_credentials.status_code, 401)
        self.assertEqual(non_json.status_code, 415)

    def test_android_app_download_is_conditional_and_public(self):
        response = self.client.get("/download/mobile-app")
        self.assertEqual(response.status_code, 404)

        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as apk_file:
            apk_file.write(b"test apk content")
            apk_path = apk_file.name
        inventory_app.MOBILE_APP_FILE = Path(apk_path)
        download = None
        try:
            login_page = self.client.get("/login")
            self.assertIn(b"Download the Android app", login_page.data)
            self.assertLess(
                login_page.data.index(b"Download the Android app"),
                login_page.data.index(b"Install the desktop app"),
            )
            self.assertIn(b'class="auth-switch pwa-download-link"', login_page.data)

            with self.client.session_transaction() as browser_session:
                browser_session["user_id"] = self.owner_id
            dashboard_page = self.client.get("/")
            self.assertEqual(dashboard_page.status_code, 200)
            self.assertLess(
                dashboard_page.data.index(b"Download Android app"),
                dashboard_page.data.index(b"Install desktop app"),
            )
            self.assertIn(b'class="side-link pwa-download-link"', dashboard_page.data)

            download = self.client.get("/download/mobile-app")
            self.assertEqual(download.status_code, 200)
            self.assertEqual(
                download.mimetype,
                "application/vnd.android.package-archive",
            )
            self.assertIn(
                "attachment; filename=small-store-inventory.apk",
                download.headers["Content-Disposition"],
            )
            self.assertEqual(download.data, b"test apk content")
            self.assertIn("no-store", download.headers["Cache-Control"])
        finally:
            if download is not None:
                download.close()
            os.unlink(apk_path)

    def test_pwa_manifest_service_worker_and_install_link(self):
        manifest = self.client.get("/static/manifest.webmanifest")
        self.assertEqual(manifest.status_code, 200)
        manifest_data = json.loads(manifest.data)
        self.assertEqual(manifest_data["display"], "standalone")
        self.assertEqual(manifest_data["scope"], "/")
        icon = self.client.get(manifest_data["icons"][0]["src"])
        self.assertEqual(icon.status_code, 200)
        icon.close()
        manifest.close()

        service_worker = self.client.get("/service-worker.js")
        self.assertEqual(service_worker.status_code, 200)
        self.assertEqual(
            service_worker.headers["Service-Worker-Allowed"],
            "/",
        )
        self.assertIn("no-cache", service_worker.headers["Cache-Control"])
        self.assertIn(b"small-store-static-v2", service_worker.data)
        self.assertIn(b"startsWith(\"/static/\")", service_worker.data)
        service_worker.close()

        login_page = self.client.get("/login")
        self.assertIn(b'rel="manifest"', login_page.data)
        self.assertIn(b"Install the desktop app", login_page.data)
        pwa_script = self.client.get("/static/pwa.js")
        self.assertIn(b'display-mode: standalone', pwa_script.data)
        self.assertIn(b'pwa-standalone', pwa_script.data)
        pwa_script.close()
        stylesheet = self.client.get("/static/styles.css")
        self.assertIn(b"html.pwa-standalone .pwa-download-link", stylesheet.data)
        stylesheet.close()

    def test_items_endpoint_rejects_invalid_token(self):
        response = self.client.get(
            "/api/items",
            headers={"Authorization": "Bearer not-a-valid-token"},
        )

        self.assertEqual(response.status_code, 401)


if __name__ == "__main__":
    unittest.main()
