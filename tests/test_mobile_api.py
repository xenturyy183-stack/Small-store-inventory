import os
import sqlite3
import tempfile
import unittest

from werkzeug.security import generate_password_hash

import app as inventory_app


class MobileApiTests(unittest.TestCase):
    def setUp(self):
        file_descriptor, self.database_path = tempfile.mkstemp(suffix=".sqlite3")
        os.close(file_descriptor)
        self.original_database = inventory_app.app.config["DATABASE"]
        self.original_testing = inventory_app.app.config["TESTING"]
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
        if os.path.exists(self.database_path):
            os.unlink(self.database_path)

    def login(self, username="mobile-owner", password="test-password"):
        response = self.client.post(
            "/api/login",
            json={"username": username, "password": password},
        )
        self.assertEqual(response.status_code, 200)
        return response.json["access_token"]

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
        self.assertEqual(
            response.json["items"],
            [
                {
                    "id": 1,
                    "name": "Apples",
                    "category": "Produce",
                    "quantity": 12,
                    "reorder_level": 4,
                    "item_code": "SKU-100001",
                    "price": 2.0,
                }
            ],
        )
        self.assertEqual(response.headers["Cache-Control"], "no-store")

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

    def test_items_endpoint_rejects_invalid_token(self):
        response = self.client.get(
            "/api/items",
            headers={"Authorization": "Bearer not-a-valid-token"},
        )

        self.assertEqual(response.status_code, 401)


if __name__ == "__main__":
    unittest.main()
