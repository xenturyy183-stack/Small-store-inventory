import csv
import io
import json
import math
import os
import re
import secrets
import sqlite3
import threading
import webbrowser
from contextlib import closing
from functools import wraps
from pathlib import Path

from flask import (
    Flask,
    Response,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from itsdangerous import BadSignature, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash


PROJECT_DIR = Path(__file__).resolve().parent
INVENTORY_FILE = PROJECT_DIR / "inventory.json"
DATABASE_FILE = PROJECT_DIR / "inventory.sqlite3"
MOBILE_APP_FILE = PROJECT_DIR / "static" / "downloads" / "small-store-inventory.apk"
SERVICE_WORKER_FILE = PROJECT_DIR / "static" / "service-worker.js"
MAX_IMPORT_BYTES = 2 * 1024 * 1024
API_TOKEN_MAX_AGE_SECONDS = 60 * 60 * 24

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    DATABASE=str(DATABASE_FILE),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE") == "1",
)


def connect_db():
    connection = sqlite3.connect(app.config["DATABASE"])
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def init_db():
    with closing(connect_db()) as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'Other',
                quantity INTEGER NOT NULL CHECK (quantity >= 0),
                reorder_level INTEGER NOT NULL DEFAULT 5 CHECK (reorder_level >= 0),
                item_code TEXT,
                unit_cost REAL CHECK (unit_cost IS NULL OR unit_cost >= 0),
                price REAL NOT NULL CHECK (price >= 0)
            );
            CREATE TABLE IF NOT EXISTS stock_movements (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                item_id INTEGER REFERENCES items(id) ON DELETE SET NULL,
                item_name TEXT NOT NULL,
                movement_type TEXT NOT NULL,
                quantity_change INTEGER NOT NULL CHECK (quantity_change != 0),
                quantity_after INTEGER NOT NULL CHECK (quantity_after >= 0),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS inventory_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                product_count INTEGER NOT NULL CHECK (product_count >= 0),
                total_units INTEGER NOT NULL CHECK (total_units >= 0),
                listed_value REAL NOT NULL CHECK (listed_value >= 0),
                cost_value REAL NOT NULL CHECK (cost_value >= 0),
                uncosted_count INTEGER NOT NULL CHECK (uncosted_count >= 0)
            );
            CREATE TABLE IF NOT EXISTS inventory_snapshot_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                snapshot_id INTEGER NOT NULL REFERENCES inventory_snapshots(id) ON DELETE CASCADE,
                item_code TEXT NOT NULL,
                name TEXT NOT NULL,
                category TEXT NOT NULL,
                quantity INTEGER NOT NULL CHECK (quantity >= 0),
                reorder_level INTEGER NOT NULL CHECK (reorder_level >= 0),
                unit_cost REAL CHECK (unit_cost IS NULL OR unit_cost >= 0),
                price REAL NOT NULL CHECK (price >= 0)
            );
            """
        )
        item_columns = {
            row["name"] for row in connection.execute("PRAGMA table_info(items)")
        }
        if "category" not in item_columns:
            connection.execute(
                "ALTER TABLE items ADD COLUMN category TEXT NOT NULL DEFAULT 'Other'"
            )
        if "reorder_level" not in item_columns:
            connection.execute(
                """
                ALTER TABLE items ADD COLUMN reorder_level INTEGER NOT NULL
                DEFAULT 5 CHECK (reorder_level >= 0)
                """
            )
        if "item_code" not in item_columns:
            connection.execute("ALTER TABLE items ADD COLUMN item_code TEXT")
        if "unit_cost" not in item_columns:
            connection.execute(
                "ALTER TABLE items ADD COLUMN unit_cost REAL CHECK (unit_cost IS NULL OR unit_cost >= 0)"
            )
        connection.execute(
            """
            UPDATE items
            SET item_code = 'SKU-' || printf('%06d', id)
            WHERE item_code IS NULL OR item_code = ''
            """
        )
        duplicate_groups = connection.execute(
            """
            SELECT user_id, name COLLATE NOCASE AS normalized_name
            FROM items
            GROUP BY user_id, name COLLATE NOCASE
            HAVING COUNT(*) > 1
            """
        ).fetchall()
        for group in duplicate_groups:
            duplicates = connection.execute(
                """
                SELECT id, quantity FROM items
                WHERE user_id = ? AND name = ? COLLATE NOCASE
                ORDER BY id
                """,
                (group["user_id"], group["normalized_name"]),
            ).fetchall()
            keep_id = duplicates[-1]["id"]
            total_quantity = sum(item["quantity"] for item in duplicates)
            duplicate_ids = [item["id"] for item in duplicates[:-1]]
            connection.execute(
                "UPDATE items SET quantity = ? WHERE id = ?",
                (total_quantity, keep_id),
            )
            connection.executemany(
                "DELETE FROM items WHERE id = ?",
                [(item_id,) for item_id in duplicate_ids],
            )
        connection.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS unique_item_name_per_user
            ON items (user_id, name COLLATE NOCASE)
            """
        )
        connection.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS unique_item_code
            ON items (item_code)
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS stock_movements_user_history
            ON stock_movements (user_id, id DESC)
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS inventory_snapshots_user_history
            ON inventory_snapshots (user_id, id DESC)
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS inventory_snapshot_items_snapshot
            ON inventory_snapshot_items (snapshot_id, id)
            """
        )
        connection.commit()


def csrf_token():
    token = session.get("_csrf_token")
    if token is None:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


@app.context_processor
def inject_csrf_token():
    return {
        "csrf_token": csrf_token,
        "mobile_app_available": MOBILE_APP_FILE.is_file(),
    }


def csv_attachment(filename, headers, rows):
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(headers)
    writer.writerows(rows)
    return Response(
        "\ufeff" + output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def spreadsheet_text(value):
    if isinstance(value, str):
        first_character = value.lstrip(" \t\r\n")[:1]
        if first_character in ("=", "+", "-", "@"):
            return "'" + value
    return value


@app.before_request
def protect_post_requests():
    if (
        request.method == "POST"
        and not (request.endpoint or "").startswith("api_")
    ):
        submitted_token = request.form.get("csrf_token", "")
        stored_token = session.get("_csrf_token", "")
        if not stored_token or not secrets.compare_digest(submitted_token, stored_token):
            return "Invalid or missing form token. Reload the page and try again.", 400

    user_id = session.get("user_id")
    g.user = None
    if user_id is not None:
        with closing(connect_db()) as connection:
            g.user = connection.execute(
                "SELECT id, username FROM users WHERE id = ?", (user_id,)
            ).fetchone()
        if g.user is None:
            session.clear()


def login_required(view):
    @wraps(view)
    def wrapped_view(**kwargs):
        if g.user is None:
            return redirect(url_for("login"))
        return view(**kwargs)

    return wrapped_view


def api_token_serializer():
    return URLSafeTimedSerializer(app.config["SECRET_KEY"], salt="mobile-api")


def api_token_required(view):
    @wraps(view)
    def wrapped_view(**kwargs):
        authorization = request.headers.get("Authorization", "")
        scheme, separator, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not separator or not token:
            return jsonify(error="Bearer token required."), 401

        try:
            payload = api_token_serializer().loads(
                token, max_age=API_TOKEN_MAX_AGE_SECONDS
            )
        except BadSignature:
            return jsonify(error="Invalid or expired bearer token."), 401

        if not isinstance(payload, dict) or type(payload.get("user_id")) is not int:
            return jsonify(error="Invalid or expired bearer token."), 401

        with closing(connect_db()) as connection:
            g.api_user = connection.execute(
                "SELECT id, username FROM users WHERE id = ?",
                (payload["user_id"],),
            ).fetchone()
        if g.api_user is None:
            return jsonify(error="Invalid or expired bearer token."), 401

        return view(**kwargs)

    return wrapped_view


def api_error(message, status):
    return jsonify(error=message), status


def api_read_item_payload(payload):
    if not isinstance(payload, dict):
        raise ValueError("Send product details as a JSON object.")

    name = payload.get("name")
    category = payload.get("category")
    quantity = payload.get("quantity")
    reorder_level = payload.get("reorder_level")
    unit_cost = payload.get("unit_cost")
    price = payload.get("price")

    if not isinstance(name, str) or not name.strip():
        raise ValueError("Enter an item name.")
    if not isinstance(category, str) or not category.strip():
        raise ValueError("Enter an item category.")
    name = name.strip()
    category = category.strip()
    name = name[:1].upper() + name[1:]
    category = category[:1].upper() + category[1:]
    if len(category) > 50:
        raise ValueError("Category must be 50 characters or fewer.")
    if type(quantity) is not int:
        raise ValueError("Quantity must be a whole number.")
    if type(reorder_level) is not int:
        raise ValueError("Reorder level must be a whole number.")
    if quantity < 0:
        raise ValueError("Quantity cannot be negative.")
    if reorder_level < 0:
        raise ValueError("Reorder level cannot be negative.")
    if unit_cost is not None and (
        isinstance(unit_cost, bool)
        or not isinstance(unit_cost, (int, float))
        or not math.isfinite(unit_cost)
        or unit_cost < 0
    ):
        raise ValueError("Unit cost must be a non-negative number.")
    if (
        isinstance(price, bool)
        or not isinstance(price, (int, float))
        or not math.isfinite(price)
        or price < 0
    ):
        raise ValueError("Unit price must be a non-negative number.")

    return name, category, quantity, reorder_level, unit_cost, price


def api_item_dict(item):
    return dict(item)


def api_load_item(connection, user_id, item_id):
    return connection.execute(
        """
        SELECT id, name, category, quantity, reorder_level, item_code, unit_cost, price
        FROM items
        WHERE id = ? AND user_id = ?
        """,
        (item_id, user_id),
    ).fetchone()


def import_legacy_inventory(connection, user_id):
    try:
        with INVENTORY_FILE.open("r", encoding="utf-8") as inventory_file:
            items = json.load(inventory_file)
    except FileNotFoundError:
        return
    except (OSError, json.JSONDecodeError) as error:
        raise RuntimeError(f"Could not read the existing inventory: {error}") from error

    if not isinstance(items, list):
        raise RuntimeError("The existing inventory file has an invalid format.")

    for item in items:
        if (
            isinstance(item, dict)
            and isinstance(item.get("name"), str)
            and isinstance(item.get("quantity"), int)
            and not isinstance(item.get("quantity"), bool)
            and isinstance(item.get("price"), (int, float))
            and math.isfinite(item["price"])
            and item["quantity"] >= 0
            and item["price"] >= 0
        ):
            existing_item = connection.execute(
                """
                SELECT id, quantity FROM items
                WHERE user_id = ? AND name = ? COLLATE NOCASE
                """,
                (user_id, item["name"]),
            ).fetchone()
            cursor = connection.execute(
                """
                INSERT INTO items
                    (user_id, name, category, quantity, reorder_level, price)
                VALUES (?, ?, ?, ?, 5, ?)
                ON CONFLICT(user_id, name COLLATE NOCASE) DO UPDATE SET
                    name = excluded.name,
                    category = excluded.category,
                    quantity = excluded.quantity,
                    reorder_level = excluded.reorder_level,
                    price = excluded.price
                """,
                (user_id, item["name"], "Other", item["quantity"], item["price"]),
            )
            item_id = existing_item["id"] if existing_item else cursor.lastrowid
            if existing_item is None:
                connection.execute(
                    "UPDATE items SET item_code = ? WHERE id = ?",
                    (format_item_code(item_id), item_id),
                )
            quantity_change = item["quantity"]
            movement_type = "Initial stock"
            if existing_item is not None:
                quantity_change -= existing_item["quantity"]
                movement_type = (
                    "Stock increased" if quantity_change > 0 else "Stock decreased"
                )
            record_stock_movement(
                connection,
                user_id,
                item_id,
                item["name"],
                movement_type,
                quantity_change,
                item["quantity"],
            )


def read_item_form():
    name = request.form.get("name", "").strip()
    category = request.form.get("category", "").strip()
    name = name[:1].upper() + name[1:]
    category = category[:1].upper() + category[1:]
    quantity_text = request.form.get("quantity", "").strip()
    reorder_level_text = request.form.get("reorder_level", "").strip()
    unit_cost_text = request.form.get("unit_cost", "").strip()
    price_text = request.form.get("price", "").strip()

    if not name:
        raise ValueError("Enter an item name.")
    if not category:
        raise ValueError("Enter an item category.")
    if len(category) > 50:
        raise ValueError("Category must be 50 characters or fewer.")

    try:
        quantity = int(quantity_text)
    except ValueError as error:
        raise ValueError("Quantity must be a whole number.") from error

    try:
        reorder_level = int(reorder_level_text)
    except ValueError as error:
        raise ValueError("Reorder level must be a whole number.") from error

    if unit_cost_text:
        try:
            unit_cost = float(unit_cost_text)
        except ValueError as error:
            raise ValueError("Unit cost must be a number.") from error
    else:
        unit_cost = None

    try:
        price = float(price_text)
    except ValueError as error:
        raise ValueError("Price must be a number.") from error

    if quantity < 0:
        raise ValueError("Quantity cannot be negative.")
    if reorder_level < 0:
        raise ValueError("Reorder level cannot be negative.")
    if unit_cost is not None and (not math.isfinite(unit_cost) or unit_cost < 0):
        raise ValueError("Unit cost must be a non-negative number.")
    if not math.isfinite(price) or price < 0:
        raise ValueError("Price must be a non-negative number.")

    return name, category, quantity, reorder_level, unit_cost, price


def record_stock_movement(
    connection, user_id, item_id, item_name, movement_type, quantity_change, quantity_after
):
    if quantity_change == 0:
        return
    connection.execute(
        """
        INSERT INTO stock_movements
            (user_id, item_id, item_name, movement_type, quantity_change, quantity_after)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (user_id, item_id, item_name, movement_type, quantity_change, quantity_after),
    )


def format_item_code(item_id):
    return f"SKU-{item_id:06d}"


def read_inventory_csv(upload):
    if not upload.filename or not upload.filename.lower().endswith(".csv"):
        raise ValueError("Choose a CSV file.")

    content = upload.stream.read(MAX_IMPORT_BYTES + 1)
    if len(content) > MAX_IMPORT_BYTES:
        raise ValueError("The CSV file must be 2 MB or smaller.")

    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise ValueError("The CSV file must use UTF-8 encoding.") from error

    reader = csv.DictReader(io.StringIO(text, newline=""))
    if not reader.fieldnames:
        raise ValueError("The CSV file is empty or missing a header row.")

    headers = [header.strip().lower() if header else "" for header in reader.fieldnames]
    if any(not header for header in headers) or len(headers) != len(set(headers)):
        raise ValueError("The CSV file has an empty or duplicate column name.")
    reader.fieldnames = headers

    required_headers = {"name", "category", "quantity", "price"}
    missing_headers = required_headers - set(headers)
    if missing_headers:
        raise ValueError(
            "The CSV must include these columns: name, category, quantity, price."
        )

    products = []
    seen_names = set()
    seen_codes = set()
    for row in reader:
        row_number = reader.line_num
        if None in row and any(value and value.strip() for value in row[None]):
            raise ValueError(f"Row {row_number} has extra values without column headers.")
        if not any(value and value.strip() for value in row.values() if value is not None):
            continue

        name = (row.get("name") or "").strip()
        category = (row.get("category") or "").strip()
        if not name:
            raise ValueError(f"Row {row_number}: enter a product name.")
        if not category:
            raise ValueError(f"Row {row_number}: enter a category.")
        if len(category) > 50:
            raise ValueError(f"Row {row_number}: category must be 50 characters or fewer.")

        try:
            quantity = int((row.get("quantity") or "").strip())
            price = float((row.get("price") or "").strip())
        except ValueError as error:
            raise ValueError(
                f"Row {row_number}: quantity must be a whole number and price must be numeric."
            ) from error

        unit_cost_text = (row.get("unit_cost") or "").strip()
        if unit_cost_text:
            try:
                unit_cost = float(unit_cost_text)
            except ValueError as error:
                raise ValueError(
                    f"Row {row_number}: unit cost must be numeric."
                ) from error
            if not math.isfinite(unit_cost) or unit_cost < 0:
                raise ValueError(
                    f"Row {row_number}: unit cost must be a non-negative number."
                )
        else:
            unit_cost = None

        reorder_text = (row.get("reorder_level") or "").strip()
        if reorder_text:
            try:
                reorder_level = int(reorder_text)
            except ValueError as error:
                raise ValueError(
                    f"Row {row_number}: reorder level must be a whole number."
                ) from error
            if reorder_level < 0:
                raise ValueError(f"Row {row_number}: reorder level cannot be negative.")
        else:
            reorder_level = None

        if quantity < 0:
            raise ValueError(f"Row {row_number}: quantity cannot be negative.")
        if not math.isfinite(price) or price < 0:
            raise ValueError(f"Row {row_number}: price must be a non-negative number.")

        name = name[:1].upper() + name[1:]
        category = category[:1].upper() + category[1:]
        normalized_name = name.casefold()
        if normalized_name in seen_names:
            raise ValueError(f"Row {row_number}: duplicate product name in the CSV.")
        seen_names.add(normalized_name)

        item_code = (row.get("item_code") or "").strip()
        if item_code:
            normalized_code = item_code.casefold()
            if normalized_code in seen_codes:
                raise ValueError(f"Row {row_number}: duplicate item code in the CSV.")
            seen_codes.add(normalized_code)

        products.append(
            {
                "row_number": row_number,
                "item_code": item_code,
                "name": name,
                "category": category,
                "quantity": quantity,
                "reorder_level": reorder_level,
                "unit_cost": unit_cost,
                "price": price,
            }
        )

    if not products:
        raise ValueError("The CSV file does not contain any product rows.")
    return products


@app.get("/register")
def register():
    if g.user is not None:
        return redirect(url_for("index"))
    return render_template("register.html")


@app.post("/register")
def create_account():
    username = request.form.get("username", "").strip().lower()
    password = request.form.get("password", "")

    if not re.fullmatch(r"[a-z0-9_]{3,32}", username):
        flash("Username must be 3–32 characters: letters, numbers, or underscores.", "error")
        return render_template("register.html"), 400
    if len(password) < 8:
        flash("Password must be at least 8 characters.", "error")
        return render_template("register.html"), 400

    try:
        with closing(connect_db()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            first_user = connection.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
            cursor = connection.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, generate_password_hash(password)),
            )
            if first_user:
                import_legacy_inventory(connection, cursor.lastrowid)
            connection.commit()
    except sqlite3.IntegrityError:
        flash("That username is already taken.", "error")
        return render_template("register.html"), 400
    except (OSError, RuntimeError, sqlite3.Error) as error:
        app.logger.exception("Could not create account")
        flash(f"Could not create account: {error}", "error")
        return render_template("register.html"), 500

    session.clear()
    session["user_id"] = cursor.lastrowid
    csrf_token()
    flash("Account created. Welcome!", "success")
    return redirect(url_for("index"))


@app.get("/login")
def login():
    if g.user is not None:
        return redirect(url_for("index"))
    return render_template("login.html")


@app.post("/login")
def sign_in():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    with closing(connect_db()) as connection:
        user = connection.execute(
            "SELECT id, username, password_hash FROM users WHERE username = ?",
            (username,),
        ).fetchone()

    if user is None or not check_password_hash(user["password_hash"], password):
        flash("Invalid username or password.", "error")
        return render_template("login.html"), 401

    session.clear()
    session["user_id"] = user["id"]
    csrf_token()
    return redirect(url_for("index"))


@app.post("/api/login")
def api_login():
    if not request.is_json:
        return jsonify(error="Send credentials as JSON."), 415

    credentials = request.get_json(silent=True)
    if not isinstance(credentials, dict):
        return jsonify(error="A JSON object with username and password is required."), 400

    username = credentials.get("username")
    password = credentials.get("password")
    if not isinstance(username, str) or not isinstance(password, str):
        return jsonify(error="Username and password must be strings."), 400

    with closing(connect_db()) as connection:
        user = connection.execute(
            "SELECT id, username, password_hash FROM users WHERE username = ?",
            (username.strip(),),
        ).fetchone()

    if user is None or not check_password_hash(user["password_hash"], password):
        return jsonify(error="Invalid username or password."), 401

    response = jsonify(
        access_token=api_token_serializer().dumps({"user_id": user["id"]}),
        token_type="Bearer",
        expires_in=API_TOKEN_MAX_AGE_SECONDS,
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@app.post("/api/register")
def api_register():
    if not request.is_json:
        return api_error("Send account details as JSON.", 415)
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return api_error("A JSON object with username and password is required.", 400)

    username = payload.get("username")
    password = payload.get("password")
    if not isinstance(username, str) or not isinstance(password, str):
        return api_error("Username and password must be strings.", 400)
    username = username.strip().lower()
    if not re.fullmatch(r"[a-z0-9_]{3,32}", username):
        return api_error(
            "Username must be 3–32 characters: letters, numbers, or underscores.",
            400,
        )
    if len(password) < 8:
        return api_error("Password must be at least 8 characters.", 400)

    try:
        with closing(connect_db()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            first_user = connection.execute(
                "SELECT COUNT(*) FROM users"
            ).fetchone()[0] == 0
            cursor = connection.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, generate_password_hash(password)),
            )
            if first_user:
                import_legacy_inventory(connection, cursor.lastrowid)
            connection.commit()
    except sqlite3.IntegrityError:
        return api_error("That username is already taken.", 409)
    except (OSError, RuntimeError, sqlite3.Error):
        app.logger.exception("Could not register mobile account")
        return api_error("Could not create the account. Please try again.", 500)

    response = jsonify(
        access_token=api_token_serializer().dumps({"user_id": cursor.lastrowid}),
        token_type="Bearer",
        expires_in=API_TOKEN_MAX_AGE_SECONDS,
    )
    response.status_code = 201
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/api/items")
@api_token_required
def api_items():
    search = request.args.get("search", "").strip()
    category = request.args.get("category", "").strip()
    with closing(connect_db()) as connection:
        conditions = ["user_id = ?"]
        parameters = [g.api_user["id"]]
        if search:
            conditions.append("name LIKE ? ESCAPE '\\'")
            parameters.append(
                "%"
                + search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                + "%"
            )
        if category:
            conditions.append("category = ? COLLATE NOCASE")
            parameters.append(category)
        items = connection.execute(
            f"""
            SELECT id, name, category, quantity, reorder_level,
                   item_code, unit_cost, price
            FROM items
            WHERE {" AND ".join(conditions)}
            ORDER BY id
            """,
            parameters,
        ).fetchall()
        categories = connection.execute(
            """
            SELECT MIN(category) AS category FROM items
            WHERE user_id = ?
            GROUP BY category COLLATE NOCASE
            ORDER BY category COLLATE NOCASE
            """,
            (g.api_user["id"],),
        ).fetchall()

    response = jsonify(
        items=[api_item_dict(item) for item in items],
        categories=[row["category"] for row in categories],
        summary={
            "total_units": sum(item["quantity"] for item in items),
            "product_types": len(items),
            "listed_value": sum(item["quantity"] * item["price"] for item in items),
            "reorder_count": sum(
                item["quantity"] <= item["reorder_level"] for item in items
            ),
        },
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@app.post("/api/items")
@api_token_required
def api_add_item():
    try:
        name, category, quantity, reorder_level, unit_cost, price = (
            api_read_item_payload(request.get_json(silent=True))
        )
    except ValueError as error:
        return api_error(str(error), 400)

    try:
        with closing(connect_db()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                """
                SELECT id, quantity, unit_cost FROM items
                WHERE user_id = ? AND name = ? COLLATE NOCASE
                """,
                (g.api_user["id"], name),
            ).fetchone()
            if existing:
                if unit_cost is None:
                    unit_cost = existing["unit_cost"]
                connection.execute(
                    """
                    UPDATE items
                    SET name = ?, category = ?, quantity = ?, reorder_level = ?,
                        unit_cost = ?, price = ?
                    WHERE id = ? AND user_id = ?
                    """,
                    (
                        name, category, quantity, reorder_level, unit_cost, price,
                        existing["id"], g.api_user["id"],
                    ),
                )
                quantity_change = quantity - existing["quantity"]
                movement_type = (
                    "Stock increased" if quantity_change > 0 else "Stock decreased"
                )
                record_stock_movement(
                    connection, g.api_user["id"], existing["id"], name,
                    movement_type, quantity_change, quantity,
                )
                item_id = existing["id"]
                status = 200
            else:
                cursor = connection.execute(
                    """
                    INSERT INTO items
                        (user_id, name, category, quantity, reorder_level, unit_cost, price)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        g.api_user["id"], name, category, quantity,
                        reorder_level, unit_cost, price,
                    ),
                )
                item_id = cursor.lastrowid
                connection.execute(
                    "UPDATE items SET item_code = ? WHERE id = ?",
                    (format_item_code(item_id), item_id),
                )
                record_stock_movement(
                    connection, g.api_user["id"], item_id, name,
                    "Initial stock", quantity, quantity,
                )
                status = 201
            item = api_load_item(connection, g.api_user["id"], item_id)
            connection.commit()
    except sqlite3.IntegrityError:
        return api_error("Another item already uses that name or code.", 409)
    except sqlite3.Error:
        app.logger.exception("Could not save mobile inventory item")
        return api_error("Could not save the item. Please try again.", 500)

    return jsonify(item=api_item_dict(item)), status


@app.put("/api/items/<int:item_id>")
@api_token_required
def api_update_item(item_id):
    try:
        name, category, quantity, reorder_level, unit_cost, price = (
            api_read_item_payload(request.get_json(silent=True))
        )
    except ValueError as error:
        return api_error(str(error), 400)

    try:
        with closing(connect_db()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            current = api_load_item(connection, g.api_user["id"], item_id)
            if current is None:
                return api_error("Item not found in your inventory.", 404)
            duplicate = connection.execute(
                """
                SELECT id FROM items
                WHERE user_id = ? AND name = ? COLLATE NOCASE AND id != ?
                """,
                (g.api_user["id"], name, item_id),
            ).fetchone()
            if duplicate:
                return api_error(
                    "Another item already uses that name. Edit that item instead.",
                    409,
                )
            connection.execute(
                """
                UPDATE items
                SET name = ?, category = ?, quantity = ?, reorder_level = ?,
                    unit_cost = ?, price = ?
                WHERE id = ? AND user_id = ?
                """,
                (
                    name, category, quantity, reorder_level, unit_cost,
                    price, item_id, g.api_user["id"],
                ),
            )
            quantity_change = quantity - current["quantity"]
            movement_type = (
                "Stock increased" if quantity_change > 0 else "Stock decreased"
            )
            record_stock_movement(
                connection, g.api_user["id"], item_id, name,
                movement_type, quantity_change, quantity,
            )
            item = api_load_item(connection, g.api_user["id"], item_id)
            connection.commit()
    except sqlite3.Error:
        app.logger.exception("Could not update mobile inventory item")
        return api_error("Could not update the item. Please try again.", 500)

    return jsonify(item=api_item_dict(item))


@app.delete("/api/items/<int:item_id>")
@api_token_required
def api_delete_item(item_id):
    try:
        with closing(connect_db()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            item = api_load_item(connection, g.api_user["id"], item_id)
            if item is None:
                return api_error("Item not found in your inventory.", 404)
            record_stock_movement(
                connection, g.api_user["id"], item_id, item["name"],
                "Item deleted", -item["quantity"], 0,
            )
            connection.execute(
                "DELETE FROM items WHERE id = ? AND user_id = ?",
                (item_id, g.api_user["id"]),
            )
            connection.commit()
    except sqlite3.Error:
        app.logger.exception("Could not delete mobile inventory item")
        return api_error("Could not delete the item. Please try again.", 500)

    return "", 204


@app.get("/api/movements")
@api_token_required
def api_movements():
    with closing(connect_db()) as connection:
        movements = connection.execute(
            """
            SELECT id, item_name, movement_type, quantity_change,
                   quantity_after, created_at
            FROM stock_movements
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 200
            """,
            (g.api_user["id"],),
        ).fetchall()
    return jsonify(movements=[dict(row) for row in movements])


@app.get("/api/snapshots")
@api_token_required
def api_snapshots():
    with closing(connect_db()) as connection:
        snapshots = connection.execute(
            """
            SELECT id, created_at, product_count, total_units, listed_value,
                   cost_value, uncosted_count
            FROM inventory_snapshots
            WHERE user_id = ?
            ORDER BY id DESC
            """,
            (g.api_user["id"],),
        ).fetchall()
    return jsonify(snapshots=[dict(row) for row in snapshots])


@app.post("/api/snapshots")
@api_token_required
def api_save_snapshot():
    try:
        with closing(connect_db()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            items = connection.execute(
                """
                SELECT item_code, name, category, quantity, reorder_level,
                       unit_cost, price
                FROM items WHERE user_id = ?
                ORDER BY category COLLATE NOCASE, name COLLATE NOCASE
                """,
                (g.api_user["id"],),
            ).fetchall()
            listed_value = sum(item["quantity"] * item["price"] for item in items)
            cost_value = sum(
                item["quantity"] * item["unit_cost"]
                for item in items if item["unit_cost"] is not None
            )
            uncosted_count = sum(item["unit_cost"] is None for item in items)
            cursor = connection.execute(
                """
                INSERT INTO inventory_snapshots (
                    user_id, product_count, total_units, listed_value,
                    cost_value, uncosted_count
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    g.api_user["id"], len(items),
                    sum(item["quantity"] for item in items),
                    listed_value, cost_value, uncosted_count,
                ),
            )
            snapshot_id = cursor.lastrowid
            connection.executemany(
                """
                INSERT INTO inventory_snapshot_items (
                    snapshot_id, item_code, name, category, quantity,
                    reorder_level, unit_cost, price
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        snapshot_id, item["item_code"], item["name"],
                        item["category"], item["quantity"],
                        item["reorder_level"], item["unit_cost"], item["price"],
                    )
                    for item in items
                ],
            )
            snapshot = connection.execute(
                """
                SELECT id, created_at, product_count, total_units, listed_value,
                       cost_value, uncosted_count
                FROM inventory_snapshots WHERE id = ? AND user_id = ?
                """,
                (snapshot_id, g.api_user["id"]),
            ).fetchone()
            connection.commit()
    except sqlite3.Error:
        app.logger.exception("Could not save mobile inventory snapshot")
        return api_error("Could not save the snapshot. Please try again.", 500)
    return jsonify(snapshot=dict(snapshot)), 201


@app.get("/api/snapshots/<int:snapshot_id>")
@api_token_required
def api_snapshot_detail(snapshot_id):
    with closing(connect_db()) as connection:
        snapshot = connection.execute(
            """
            SELECT id, created_at, product_count, total_units, listed_value,
                   cost_value, uncosted_count
            FROM inventory_snapshots
            WHERE id = ? AND user_id = ?
            """,
            (snapshot_id, g.api_user["id"]),
        ).fetchone()
        if snapshot is None:
            return api_error("Snapshot not found.", 404)
        items = connection.execute(
            """
            SELECT item_code, name, category, quantity, reorder_level,
                   unit_cost, price
            FROM inventory_snapshot_items
            WHERE snapshot_id = ?
            ORDER BY category COLLATE NOCASE, name COLLATE NOCASE
            """,
            (snapshot_id,),
        ).fetchall()
    return jsonify(snapshot=dict(snapshot), items=[dict(item) for item in items])


@app.get("/api/snapshots/<int:snapshot_id>/export")
@api_token_required
def api_export_snapshot(snapshot_id):
    with closing(connect_db()) as connection:
        snapshot = connection.execute(
            """
            SELECT id, created_at, product_count, total_units, listed_value,
                   cost_value, uncosted_count
            FROM inventory_snapshots
            WHERE id = ? AND user_id = ?
            """,
            (snapshot_id, g.api_user["id"]),
        ).fetchone()
        if snapshot is None:
            return api_error("Snapshot not found.", 404)
        items = connection.execute(
            """
            SELECT item_code, name, category, quantity, reorder_level,
                   unit_cost, price
            FROM inventory_snapshot_items
            WHERE snapshot_id = ?
            ORDER BY category COLLATE NOCASE, name COLLATE NOCASE
            """,
            (snapshot_id,),
        ).fetchall()

    rows = [
        (
            "SNAPSHOT",
            snapshot["id"],
            snapshot["created_at"],
            "",
            "",
            "",
            snapshot["product_count"],
            snapshot["uncosted_count"],
            snapshot["total_units"],
            "",
            "",
            "",
            "",
            snapshot["cost_value"],
            snapshot["listed_value"],
        )
    ]
    rows.extend(
        (
            "PRODUCT",
            snapshot["id"],
            snapshot["created_at"],
            spreadsheet_text(item["item_code"]),
            spreadsheet_text(item["name"]),
            spreadsheet_text(item["category"]),
            "",
            "",
            "",
            item["quantity"],
            item["reorder_level"],
            item["unit_cost"] if item["unit_cost"] is not None else "",
            item["price"],
            (
                item["quantity"] * item["unit_cost"]
                if item["unit_cost"] is not None else ""
            ),
            item["quantity"] * item["price"],
        )
        for item in items
    )
    response = csv_attachment(
        f"inventory-snapshot-{snapshot['id']}.csv",
        (
            "record_type", "snapshot_id", "saved_at_utc", "item_code",
            "product", "category", "product_count", "products_without_cost",
            "total_units", "quantity", "reorder_level", "unit_cost",
            "unit_price", "cost_valuation", "listed_price_value",
        ),
        rows,
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/api/valuation")
@api_token_required
def api_valuation():
    report = load_valuation_report(g.api_user["id"])
    return jsonify(
        items=[dict(item) for item in report["items"]],
        categories=[dict(category) for category in report["category_totals"]],
        totals={
            "total_value": report["total_value"],
            "valued_products": report["valued_products"],
            "uncosted_products": report["uncosted_products"],
            "total_units": report["total_units"],
            "listed_value": report["listed_value"],
        },
    )


@app.get("/api/export/<string:report>")
@api_token_required
def api_export(report):
    user_id = g.api_user["id"]
    if report == "inventory":
        with closing(connect_db()) as connection:
            items = connection.execute(
                """
                SELECT item_code, name, category, quantity, reorder_level,
                       unit_cost, price
                FROM items WHERE user_id = ? ORDER BY id
                """,
                (user_id,),
            ).fetchall()
        response = csv_attachment(
            "inventory.csv",
            (
                "item_code", "name", "category", "quantity",
                "reorder_level", "unit_cost", "price",
            ),
            (
                (
                    item["item_code"], spreadsheet_text(item["name"]),
                    spreadsheet_text(item["category"]), item["quantity"],
                    item["reorder_level"],
                    item["unit_cost"] if item["unit_cost"] is not None else "",
                    item["price"],
                )
                for item in items
            ),
        )
    elif report == "movements":
        with closing(connect_db()) as connection:
            movements = connection.execute(
                """
                SELECT item_name, movement_type, quantity_change,
                       quantity_after, created_at
                FROM stock_movements WHERE user_id = ? ORDER BY id DESC
                """,
                (user_id,),
            ).fetchall()
        response = csv_attachment(
            "stock-movements.csv",
            (
                "date_time_utc", "item", "movement",
                "quantity_change", "quantity_after",
            ),
            (
                (
                    movement["created_at"],
                    spreadsheet_text(movement["item_name"]),
                    spreadsheet_text(movement["movement_type"]),
                    movement["quantity_change"],
                    movement["quantity_after"],
                )
                for movement in movements
            ),
        )
    elif report == "valuation":
        valuation_report = load_valuation_report(user_id)
        rows = [
            (
                "TOTAL", "", "", "", len(valuation_report["items"]),
                valuation_report["uncosted_products"],
                valuation_report["total_units"], "", "",
                valuation_report["total_value"], valuation_report["listed_value"],
            )
        ]
        rows.extend(
            (
                "CATEGORY", spreadsheet_text(category["category"]), "", "",
                category["product_count"], category["uncosted_count"], "", "", "",
                category["value"], category["listed_value"],
            )
            for category in valuation_report["category_totals"]
        )
        rows.extend(
            (
                "PRODUCT", spreadsheet_text(item["category"]),
                spreadsheet_text(item["item_code"]), spreadsheet_text(item["name"]),
                "", "", item["quantity"],
                item["unit_cost"] if item["unit_cost"] is not None else "",
                item["price"],
                (
                    item["quantity"] * item["unit_cost"]
                    if item["unit_cost"] is not None else ""
                ),
                item["quantity"] * item["price"],
            )
            for item in valuation_report["items"]
        )
        response = csv_attachment(
            "valuation-report.csv",
            (
                "record_type", "category", "item_code", "product",
                "product_count", "products_without_cost", "on_hand",
                "unit_cost", "unit_price", "cost_valuation",
                "listed_price_value",
            ),
            rows,
        )
    else:
        return api_error("Unknown export type.", 404)

    response.headers["Cache-Control"] = "no-store"
    return response


@app.post("/api/import")
@api_token_required
def api_import_inventory():
    upload = request.files.get("file")
    if upload is None:
        return api_error("Choose a CSV file to import.", 400)
    try:
        products = read_inventory_csv(upload)
    except (ValueError, csv.Error) as error:
        return api_error(f"Could not import CSV: {error}", 400)

    added = 0
    updated = 0
    try:
        with closing(connect_db()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            for product in products:
                existing_item = None
                if product["item_code"]:
                    existing_item = connection.execute(
                        """
                        SELECT id, quantity, reorder_level, unit_cost
                        FROM items WHERE user_id = ? AND item_code = ?
                        """,
                        (g.api_user["id"], product["item_code"]),
                    ).fetchone()
                if existing_item is None:
                    existing_item = connection.execute(
                        """
                        SELECT id, quantity, reorder_level, unit_cost
                        FROM items WHERE user_id = ? AND name = ? COLLATE NOCASE
                        """,
                        (g.api_user["id"], product["name"]),
                    ).fetchone()

                reorder_level = product["reorder_level"]
                if reorder_level is None:
                    reorder_level = existing_item["reorder_level"] if existing_item else 5
                unit_cost = product["unit_cost"]
                if unit_cost is None and existing_item:
                    unit_cost = existing_item["unit_cost"]

                if existing_item:
                    connection.execute(
                        """
                        UPDATE items
                        SET name = ?, category = ?, quantity = ?, reorder_level = ?,
                            unit_cost = ?, price = ?
                        WHERE id = ? AND user_id = ?
                        """,
                        (
                            product["name"], product["category"], product["quantity"],
                            reorder_level, unit_cost, product["price"],
                            existing_item["id"], g.api_user["id"],
                        ),
                    )
                    quantity_change = (
                        product["quantity"] - existing_item["quantity"]
                    )
                    movement_type = (
                        "Stock increased" if quantity_change > 0 else "Stock decreased"
                    )
                    record_stock_movement(
                        connection, g.api_user["id"], existing_item["id"],
                        product["name"], movement_type, quantity_change,
                        product["quantity"],
                    )
                    updated += 1
                else:
                    cursor = connection.execute(
                        """
                        INSERT INTO items (
                            user_id, name, category, quantity, reorder_level,
                            unit_cost, price
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            g.api_user["id"], product["name"], product["category"],
                            product["quantity"], reorder_level, unit_cost,
                            product["price"],
                        ),
                    )
                    connection.execute(
                        "UPDATE items SET item_code = ? WHERE id = ?",
                        (format_item_code(cursor.lastrowid), cursor.lastrowid),
                    )
                    record_stock_movement(
                        connection, g.api_user["id"], cursor.lastrowid,
                        product["name"], "Initial stock", product["quantity"],
                        product["quantity"],
                    )
                    added += 1
            connection.commit()
    except sqlite3.IntegrityError:
        return api_error(
            "Import failed because product names or codes conflict. No rows were imported.",
            409,
        )
    except sqlite3.Error:
        app.logger.exception("Could not import mobile inventory CSV")
        return api_error("Could not import inventory. No rows were imported.", 500)
    return jsonify(added=added, updated=updated)


@app.post("/logout")
@login_required
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


@app.get("/download/mobile-app")
def download_mobile_app():
    if not MOBILE_APP_FILE.is_file():
        return "The Android app download is not available yet.", 404
    response = send_file(
        MOBILE_APP_FILE,
        mimetype="application/vnd.android.package-archive",
        as_attachment=True,
        download_name="small-store-inventory.apk",
        conditional=True,
    )
    response.headers["Cache-Control"] = "private, no-store"
    return response


@app.get("/service-worker.js")
def service_worker():
    response = send_file(
        SERVICE_WORKER_FILE,
        mimetype="application/javascript",
        conditional=True,
    )
    response.headers["Service-Worker-Allowed"] = "/"
    response.headers["Cache-Control"] = "no-cache"
    return response


@app.get("/movements")
@login_required
def movements():
    with closing(connect_db()) as connection:
        stock_movements = connection.execute(
            """
            SELECT item_name, movement_type, quantity_change, quantity_after, created_at
            FROM stock_movements
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 200
            """,
            (g.user["id"],),
        ).fetchall()
    return render_template(
        "movements.html",
        movements=stock_movements,
        username=g.user["username"],
    )


@app.get("/export/movements")
@login_required
def export_movements():
    with closing(connect_db()) as connection:
        stock_movements = connection.execute(
            """
            SELECT item_name, movement_type, quantity_change, quantity_after, created_at
            FROM stock_movements
            WHERE user_id = ?
            ORDER BY id DESC
            """,
            (g.user["id"],),
        ).fetchall()
    return csv_attachment(
        "stock-movements.csv",
        ("date_time_utc", "item", "movement", "quantity_change", "quantity_after"),
        (
            (
                movement["created_at"],
                spreadsheet_text(movement["item_name"]),
                spreadsheet_text(movement["movement_type"]),
                movement["quantity_change"],
                movement["quantity_after"],
            )
            for movement in stock_movements
        ),
    )


@app.get("/snapshots")
@login_required
def snapshots():
    with closing(connect_db()) as connection:
        saved_snapshots = connection.execute(
            """
            SELECT id, created_at, product_count, total_units, listed_value,
                   cost_value, uncosted_count
            FROM inventory_snapshots
            WHERE user_id = ?
            ORDER BY id DESC
            """,
            (g.user["id"],),
        ).fetchall()
    return render_template(
        "snapshots.html",
        snapshots=saved_snapshots,
        snapshot=None,
        items=[],
        username=g.user["username"],
    )


@app.post("/snapshots")
@login_required
def save_snapshot():
    try:
        with closing(connect_db()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            items = connection.execute(
                """
                SELECT item_code, name, category, quantity, reorder_level,
                       unit_cost, price
                FROM items
                WHERE user_id = ?
                ORDER BY category COLLATE NOCASE, name COLLATE NOCASE
                """,
                (g.user["id"],),
            ).fetchall()
            listed_value = sum(item["quantity"] * item["price"] for item in items)
            cost_value = sum(
                item["quantity"] * item["unit_cost"]
                for item in items
                if item["unit_cost"] is not None
            )
            uncosted_count = sum(item["unit_cost"] is None for item in items)
            cursor = connection.execute(
                """
                INSERT INTO inventory_snapshots (
                    user_id, product_count, total_units, listed_value,
                    cost_value, uncosted_count
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    g.user["id"],
                    len(items),
                    sum(item["quantity"] for item in items),
                    listed_value,
                    cost_value,
                    uncosted_count,
                ),
            )
            connection.executemany(
                """
                INSERT INTO inventory_snapshot_items (
                    snapshot_id, item_code, name, category, quantity,
                    reorder_level, unit_cost, price
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        cursor.lastrowid,
                        item["item_code"],
                        item["name"],
                        item["category"],
                        item["quantity"],
                        item["reorder_level"],
                        item["unit_cost"],
                        item["price"],
                    )
                    for item in items
                ],
            )
            connection.commit()
        flash("Inventory snapshot saved.", "success")
    except sqlite3.Error:
        app.logger.exception("Could not save inventory snapshot")
        flash("Could not save the inventory snapshot. Please try again.", "error")
    return redirect(url_for("snapshots"))


@app.get("/snapshots/<int:snapshot_id>")
@login_required
def snapshot_detail(snapshot_id):
    with closing(connect_db()) as connection:
        saved_snapshot = connection.execute(
            """
            SELECT id, created_at, product_count, total_units, listed_value,
                   cost_value, uncosted_count
            FROM inventory_snapshots
            WHERE id = ? AND user_id = ?
            """,
            (snapshot_id, g.user["id"]),
        ).fetchone()
        if saved_snapshot is None:
            flash("Snapshot not found.", "error")
            return redirect(url_for("snapshots"))
        items = connection.execute(
            """
            SELECT item_code, name, category, quantity, reorder_level,
                   unit_cost, price
            FROM inventory_snapshot_items
            WHERE snapshot_id = ?
            ORDER BY category COLLATE NOCASE, name COLLATE NOCASE
            """,
            (saved_snapshot["id"],),
        ).fetchall()
        saved_snapshots = []
    return render_template(
        "snapshots.html",
        snapshots=saved_snapshots,
        snapshot=saved_snapshot,
        items=items,
        username=g.user["username"],
    )


@app.get("/snapshots/<int:snapshot_id>/export")
@login_required
def export_snapshot(snapshot_id):
    with closing(connect_db()) as connection:
        saved_snapshot = connection.execute(
            """
            SELECT id, created_at, product_count, total_units, listed_value,
                   cost_value, uncosted_count
            FROM inventory_snapshots
            WHERE id = ? AND user_id = ?
            """,
            (snapshot_id, g.user["id"]),
        ).fetchone()
        if saved_snapshot is None:
            flash("Snapshot not found.", "error")
            return redirect(url_for("snapshots"))
        items = connection.execute(
            """
            SELECT item_code, name, category, quantity, reorder_level,
                   unit_cost, price
            FROM inventory_snapshot_items
            WHERE snapshot_id = ?
            ORDER BY category COLLATE NOCASE, name COLLATE NOCASE
            """,
            (saved_snapshot["id"],),
        ).fetchall()

    rows = [
        (
            "SNAPSHOT",
            saved_snapshot["id"],
            saved_snapshot["created_at"],
            "",
            "",
            "",
            saved_snapshot["product_count"],
            saved_snapshot["uncosted_count"],
            saved_snapshot["total_units"],
            "",
            "",
            "",
            "",
            saved_snapshot["cost_value"],
            saved_snapshot["listed_value"],
        )
    ]
    rows.extend(
        (
            "PRODUCT",
            saved_snapshot["id"],
            saved_snapshot["created_at"],
            spreadsheet_text(item["item_code"]),
            spreadsheet_text(item["name"]),
            spreadsheet_text(item["category"]),
            "",
            "",
            "",
            item["quantity"],
            item["reorder_level"],
            item["unit_cost"] if item["unit_cost"] is not None else "",
            item["price"],
            (
                item["quantity"] * item["unit_cost"]
                if item["unit_cost"] is not None
                else ""
            ),
            item["quantity"] * item["price"],
        )
        for item in items
    )
    return csv_attachment(
        "inventory-snapshot-{}.csv".format(saved_snapshot["id"]),
        (
            "record_type",
            "snapshot_id",
            "saved_at_utc",
            "item_code",
            "product",
            "category",
            "product_count",
            "products_without_cost",
            "total_units",
            "quantity",
            "reorder_level",
            "unit_cost",
            "unit_price",
            "cost_valuation",
            "listed_price_value",
        ),
        rows,
    )


def load_valuation_report(user_id):
    with closing(connect_db()) as connection:
        items = connection.execute(
            """
            SELECT item_code, name, category, quantity, unit_cost, price
            FROM items
            WHERE user_id = ?
            ORDER BY category COLLATE NOCASE, name COLLATE NOCASE
            """,
            (user_id,),
        ).fetchall()
        category_totals = connection.execute(
            """
            SELECT
                MIN(category) AS category,
                COUNT(*) AS product_count,
                COUNT(CASE WHEN unit_cost IS NULL THEN 1 END) AS uncosted_count,
                COALESCE(
                    SUM(CASE WHEN unit_cost IS NOT NULL
                        THEN quantity * unit_cost ELSE 0 END),
                    0
                ) AS value,
                COALESCE(SUM(quantity * price), 0) AS listed_value
            FROM items
            WHERE user_id = ?
            GROUP BY category COLLATE NOCASE
            ORDER BY category COLLATE NOCASE
            """,
            (user_id,),
        ).fetchall()

    total_value = sum(
        item["quantity"] * item["unit_cost"]
        for item in items
        if item["unit_cost"] is not None
    )
    valued_products = sum(item["unit_cost"] is not None for item in items)
    uncosted_products = len(items) - valued_products
    return {
        "items": items,
        "category_totals": category_totals,
        "total_value": total_value,
        "valued_products": valued_products,
        "uncosted_products": uncosted_products,
        "total_units": sum(item["quantity"] for item in items),
        "listed_value": sum(item["quantity"] * item["price"] for item in items),
    }


@app.get("/valuation")
@login_required
def valuation():
    report = load_valuation_report(g.user["id"])
    return render_template(
        "valuation.html",
        **report,
        username=g.user["username"],
    )


@app.get("/export/valuation")
@login_required
def export_valuation():
    report = load_valuation_report(g.user["id"])
    rows = [
        (
            "TOTAL",
            "",
            "",
            "",
            len(report["items"]),
            report["uncosted_products"],
            report["total_units"],
            "",
            "",
            report["total_value"],
            report["listed_value"],
        )
    ]
    rows.extend(
        (
            "CATEGORY",
            spreadsheet_text(category["category"]),
            "",
            "",
            category["product_count"],
            category["uncosted_count"],
            "",
            "",
            "",
            category["value"],
            category["listed_value"],
        )
        for category in report["category_totals"]
    )
    rows.extend(
        (
            "PRODUCT",
            spreadsheet_text(item["category"]),
            spreadsheet_text(item["item_code"]),
            spreadsheet_text(item["name"]),
            "",
            "",
            item["quantity"],
            item["unit_cost"] if item["unit_cost"] is not None else "",
            item["price"],
            (
                item["quantity"] * item["unit_cost"]
                if item["unit_cost"] is not None
                else ""
            ),
            item["quantity"] * item["price"],
        )
        for item in report["items"]
    )
    return csv_attachment(
        "valuation-report.csv",
        (
            "record_type",
            "category",
            "item_code",
            "product",
            "product_count",
            "products_without_cost",
            "on_hand",
            "unit_cost",
            "unit_price",
            "cost_valuation",
            "listed_price_value",
        ),
        rows,
    )


@app.get("/export")
@login_required
def export_inventory():
    with closing(connect_db()) as connection:
        items = connection.execute(
            """
            SELECT item_code, name, category, quantity, reorder_level, unit_cost, price
            FROM items
            WHERE user_id = ?
            ORDER BY id
            """,
            (g.user["id"],),
        ).fetchall()

    return csv_attachment(
        "inventory.csv",
        ("item_code", "name", "category", "quantity", "reorder_level", "unit_cost", "price"),
        (
            (
                item["item_code"],
                item["name"],
                item["category"],
                item["quantity"],
                item["reorder_level"],
                item["unit_cost"] if item["unit_cost"] is not None else "",
                item["price"],
            )
            for item in items
        ),
    )


@app.post("/import")
@login_required
def import_inventory():
    upload = request.files.get("file")
    if upload is None:
        flash("Choose a CSV file to import.", "error")
        return redirect(url_for("index"))

    try:
        products = read_inventory_csv(upload)
    except (ValueError, csv.Error) as error:
        flash(f"Could not import CSV: {error}", "error")
        return redirect(url_for("index"))

    added = 0
    updated = 0
    try:
        with closing(connect_db()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            for product in products:
                existing_item = None
                if product["item_code"]:
                    existing_item = connection.execute(
                        """
                        SELECT id, quantity, reorder_level, unit_cost
                        FROM items
                        WHERE user_id = ? AND item_code = ?
                        """,
                        (g.user["id"], product["item_code"]),
                    ).fetchone()
                if existing_item is None:
                    existing_item = connection.execute(
                        """
                        SELECT id, quantity, reorder_level, unit_cost
                        FROM items
                        WHERE user_id = ? AND name = ? COLLATE NOCASE
                        """,
                        (g.user["id"], product["name"]),
                    ).fetchone()

                reorder_level = product["reorder_level"]
                if reorder_level is None:
                    reorder_level = (
                        existing_item["reorder_level"] if existing_item else 5
                    )
                unit_cost = product["unit_cost"]
                if unit_cost is None and existing_item:
                    unit_cost = existing_item["unit_cost"]

                if existing_item:
                    connection.execute(
                        """
                        UPDATE items
                        SET name = ?, category = ?, quantity = ?, reorder_level = ?,
                            unit_cost = ?, price = ?
                        WHERE id = ? AND user_id = ?
                        """,
                        (
                            product["name"],
                            product["category"],
                            product["quantity"],
                            reorder_level,
                            unit_cost,
                            product["price"],
                            existing_item["id"],
                            g.user["id"],
                        ),
                    )
                    quantity_change = product["quantity"] - existing_item["quantity"]
                    movement_type = (
                        "Stock increased" if quantity_change > 0 else "Stock decreased"
                    )
                    record_stock_movement(
                        connection,
                        g.user["id"],
                        existing_item["id"],
                        product["name"],
                        movement_type,
                        quantity_change,
                        product["quantity"],
                    )
                    updated += 1
                else:
                    cursor = connection.execute(
                        """
                        INSERT INTO items
                            (user_id, name, category, quantity, reorder_level, unit_cost, price)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            g.user["id"],
                            product["name"],
                            product["category"],
                            product["quantity"],
                            reorder_level,
                            unit_cost,
                            product["price"],
                        ),
                    )
                    connection.execute(
                        "UPDATE items SET item_code = ? WHERE id = ?",
                        (format_item_code(cursor.lastrowid), cursor.lastrowid),
                    )
                    record_stock_movement(
                        connection,
                        g.user["id"],
                        cursor.lastrowid,
                        product["name"],
                        "Initial stock",
                        product["quantity"],
                        product["quantity"],
                    )
                    added += 1
            connection.commit()
        flash(f"Import complete: added {added} and updated {updated} products.", "success")
    except sqlite3.IntegrityError:
        flash(
            "Import failed because product names or codes conflict with your inventory. "
            "No rows were imported.",
            "error",
        )
    except sqlite3.Error:
        app.logger.exception("Could not import inventory CSV")
        flash("Could not import the inventory. No rows were imported.", "error")
    return redirect(url_for("index"))


@app.get("/")
@login_required
def index():
    search = request.args.get("search", "").strip()
    category = request.args.get("category", "").strip()
    with closing(connect_db()) as connection:
        conditions = ["user_id = ?"]
        parameters = [g.user["id"]]
        if search:
            conditions.append("name LIKE ? ESCAPE '\\'")
            parameters.append(
                "%"
                + search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                + "%"
            )
        if category:
            conditions.append("category = ? COLLATE NOCASE")
            parameters.append(category)
        items = connection.execute(
            f"""
            SELECT id, name, category, quantity, reorder_level, item_code, unit_cost, price
            FROM items
            WHERE {" AND ".join(conditions)}
            ORDER BY id
            """,
            parameters,
        ).fetchall()
        categories = connection.execute(
            """
            SELECT MIN(category) AS category FROM items
            WHERE user_id = ?
            GROUP BY category COLLATE NOCASE
            ORDER BY category COLLATE NOCASE
            """,
            (g.user["id"],),
        ).fetchall()

    total_items = sum(item["quantity"] for item in items)
    total_value = sum(item["quantity"] * item["price"] for item in items)
    reorder_count = sum(
        item["quantity"] <= item["reorder_level"] for item in items
    )
    return render_template(
        "index.html",
        items=items,
        search=search,
        category=category,
        categories=categories,
        total_items=total_items,
        total_value=total_value,
        reorder_count=reorder_count,
        username=g.user["username"],
    )


@app.post("/add")
@login_required
def add_item():
    try:
        name, category, quantity, reorder_level, unit_cost, price = read_item_form()
        with closing(connect_db()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing_item = connection.execute(
                """
                SELECT id, quantity, unit_cost FROM items
                WHERE user_id = ? AND name = ? COLLATE NOCASE
                """,
                (g.user["id"], name),
            ).fetchone()
            if existing_item:
                if unit_cost is None:
                    unit_cost = existing_item["unit_cost"]
                connection.execute(
                    """
                    UPDATE items
                    SET name = ?, category = ?, quantity = ?, reorder_level = ?,
                        unit_cost = ?, price = ?
                    WHERE id = ? AND user_id = ?
                    """,
                    (
                        name,
                        category,
                        quantity,
                        reorder_level,
                        unit_cost,
                        price,
                        existing_item["id"],
                        g.user["id"],
                    ),
                )
                quantity_change = quantity - existing_item["quantity"]
                movement_type = (
                    "Stock increased" if quantity_change > 0 else "Stock decreased"
                )
                record_stock_movement(
                    connection,
                    g.user["id"],
                    existing_item["id"],
                    name,
                    movement_type,
                    quantity_change,
                    quantity,
                )
            else:
                cursor = connection.execute(
                    """
                    INSERT INTO items
                        (user_id, name, category, quantity, reorder_level, unit_cost, price)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        g.user["id"],
                        name,
                        category,
                        quantity,
                        reorder_level,
                        unit_cost,
                        price,
                    ),
                )
                connection.execute(
                    "UPDATE items SET item_code = ? WHERE id = ?",
                    (format_item_code(cursor.lastrowid), cursor.lastrowid),
                )
                record_stock_movement(
                    connection,
                    g.user["id"],
                    cursor.lastrowid,
                    name,
                    "Initial stock",
                    quantity,
                    quantity,
                )
            connection.commit()
        if existing_item:
            flash(f"Updated existing item {name}.", "success")
        else:
            flash(f"Added {name}.", "success")
    except ValueError as error:
        flash(str(error), "error")
    except sqlite3.Error:
        app.logger.exception("Could not add inventory item")
        flash("Could not save the item. Please try again.", "error")
    return redirect(url_for("index"))


@app.post("/update/<int:item_id>")
@login_required
def update_item(item_id):
    try:
        name, category, quantity, reorder_level, unit_cost, price = read_item_form()
        with closing(connect_db()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            current_item = connection.execute(
                "SELECT id, name, quantity FROM items WHERE id = ? AND user_id = ?",
                (item_id, g.user["id"]),
            ).fetchone()
            if current_item is None:
                flash("Item not found in your inventory.", "error")
                return redirect(url_for("index"))
            duplicate = connection.execute(
                """
                SELECT id FROM items
                WHERE user_id = ? AND name = ? COLLATE NOCASE AND id != ?
                """,
                (g.user["id"], name, item_id),
            ).fetchone()
            if duplicate:
                flash("Another item already uses that name. Edit that item instead.", "error")
                return redirect(url_for("index"))
            result = connection.execute(
                """
                UPDATE items
                SET name = ?, category = ?, quantity = ?, reorder_level = ?,
                    unit_cost = ?, price = ?
                WHERE id = ? AND user_id = ?
                """,
                (
                    name,
                    category,
                    quantity,
                    reorder_level,
                    unit_cost,
                    price,
                    item_id,
                    g.user["id"],
                ),
            )
            quantity_change = quantity - current_item["quantity"]
            movement_type = (
                "Stock increased" if quantity_change > 0 else "Stock decreased"
            )
            record_stock_movement(
                connection,
                g.user["id"],
                item_id,
                name,
                movement_type,
                quantity_change,
                quantity,
            )
            connection.commit()
        if result.rowcount:
            flash(f"Updated {name}.", "success")
        else:
            flash("Item not found in your inventory.", "error")
    except ValueError as error:
        flash(str(error), "error")
    except sqlite3.IntegrityError:
        flash("Another item already uses that name. Edit that item instead.", "error")
    except sqlite3.Error:
        app.logger.exception("Could not update inventory item")
        flash("Could not update the item. Please try again.", "error")
    return redirect(url_for("index"))


@app.post("/delete/<int:item_id>")
@login_required
def delete_item(item_id):
    try:
        with closing(connect_db()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            item = connection.execute(
                "SELECT name, quantity FROM items WHERE id = ? AND user_id = ?",
                (item_id, g.user["id"]),
            ).fetchone()
            if item is None:
                flash("Item not found in your inventory.", "error")
                return redirect(url_for("index"))
            record_stock_movement(
                connection,
                g.user["id"],
                item_id,
                item["name"],
                "Item deleted",
                -item["quantity"],
                0,
            )
            result = connection.execute(
                "DELETE FROM items WHERE id = ? AND user_id = ?",
                (item_id, g.user["id"]),
            )
            connection.commit()
        if result.rowcount:
            flash("Item deleted.", "success")
        else:
            flash("Item not found in your inventory.", "error")
    except sqlite3.Error:
        app.logger.exception("Could not delete inventory item")
        flash("Could not delete the item. Please try again.", "error")
    return redirect(url_for("index"))


init_db()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    threading.Timer(
        1,
        webbrowser.open,
        args=(f"http://127.0.0.1:{port}",),
    ).start()
    app.run(
        host="127.0.0.1",
        port=port,
        debug=os.environ.get("FLASK_DEBUG") == "1",
        use_reloader=False,
    )
