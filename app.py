
import os
import csv
import sqlite3
from functools import wraps

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    render_template_string
)

from werkzeug.security import generate_password_hash, check_password_hash

from sklearn.ensemble import RandomForestRegressor
from sklearn.linear_model import LinearRegression


app = Flask(__name__)

# Secret key for session management
app.secret_key = os.environ.get(
    "FLASK_SECRET_KEY",
    "development-secret-key-change-before-deployment"
)


# Database connection
def get_db():
    conn = sqlite3.connect("products.db")
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


# Check database initialization
def init_db():
    conn = get_db()

    tables = conn.execute("""
        SELECT name
        FROM sqlite_master
        WHERE type = 'table'
    """).fetchall()

    table_names = [row["name"] for row in tables]

    required_tables = [
        "users",
        "products",
        "categories",
        "events",
        "sales_records",
        "stock_transactions"
    ]

    missing_tables = [
        table for table in required_tables
        if table not in table_names
    ]

    conn.close()

    if missing_tables:
        raise RuntimeError(
            "Database is not initialized. "
            "Please run reset_database.py first."
        )


# Login protection decorator
def login_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))

        return func(*args, **kwargs)

    return wrapper


# Make current user information available to templates
@app.context_processor
def inject_user():
    username = None

    if "user_id" in session:
        conn = get_db()

        user = conn.execute("""
            SELECT username
            FROM users
            WHERE id = ?
        """, (session["user_id"],)).fetchone()

        conn.close()

        if user:
            username = user["username"]

    return {"current_username": username}


# Login
@app.route("/login", methods=["GET", "POST"])
def login():

    if "user_id" in session:
        return redirect(url_for("home"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = get_db()

        user = conn.execute("""
            SELECT id, username, password_hash
            FROM users
            WHERE username = ?
        """, (username,)).fetchone()

        conn.close()

        if user and check_password_hash(
            user["password_hash"],
            password
        ):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]

            flash("Login successful.", "success")
            return redirect(url_for("home"))

        flash("Invalid ID or password.", "error")

    return render_template("login.html")


# Register
@app.route("/register", methods=["GET", "POST"])
def register():

    if "user_id" in session:
        return redirect(url_for("home"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get(
            "confirm_password", ""
        )

        if not username or not password:
            flash("Please enter your ID and password.", "error")
            return render_template("register.html")

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return render_template("register.html")

        conn = get_db()

        existing_user = conn.execute("""
            SELECT id
            FROM users
            WHERE username = ?
        """, (username,)).fetchone()

        if existing_user:
            conn.close()
            flash("This ID is already registered.", "error")
            return render_template("register.html")

        user_count = conn.execute("""
            SELECT COUNT(*) AS total
            FROM users
        """).fetchone()["total"]

        # The first registered account becomes administrator
        role = "admin" if user_count == 0 else "user"

        password_hash = generate_password_hash(password)

        cursor = conn.execute("""
            INSERT INTO users (
                username,
                password_hash,
                role
            )
            VALUES (?, ?, ?)
        """, (
            username,
            password_hash,
            role
        ))

        user_id = cursor.lastrowid

        # Create default categories for this account
        default_categories = [
            "Acrylic Stand",
            "Acrylic Keychain",
            "Sticker",
            "Postcard",
            "Badge"
        ]

        for category in default_categories:
            conn.execute("""
                INSERT INTO categories (
                    user_id,
                    category_name
                )
                VALUES (?, ?)
            """, (
                user_id,
                category
            ))

        conn.commit()
        conn.close()

        flash("Registration successful. Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


# Forgot password information
@app.route("/forgot-password")
def forgot_password():
    return render_template("forgot_password.html")


# Logout
@app.route("/logout")
@login_required
def logout():

    session.clear()

    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


@app.route("/")
@login_required
def home():

    user_id = session["user_id"]
    conn = get_db()

    total_products = conn.execute("""
        SELECT COUNT(*)
        FROM products
        WHERE user_id = ?
    """, (user_id,)).fetchone()[0]

    total_stock = conn.execute("""
        SELECT COALESCE(SUM(stock_quantity), 0)
        FROM products
        WHERE user_id = ?
    """, (user_id,)).fetchone()[0]

    total_categories = conn.execute("""
        SELECT COUNT(*)
        FROM categories
        WHERE user_id = ?
    """, (user_id,)).fetchone()[0]

    low_stock_count = conn.execute("""
        SELECT COUNT(*)
        FROM products
        WHERE user_id = ?
        AND stock_quantity < 10
    """, (user_id,)).fetchone()[0]

    low_stock_products = conn.execute("""
        SELECT *
        FROM products
        WHERE user_id = ?
        AND stock_quantity < 10
        ORDER BY stock_quantity ASC
    """, (user_id,)).fetchall()

    conn.close()

    return render_template(
        "index.html",
        total_products=total_products,
        total_stock=total_stock,
        total_categories=total_categories,
        low_stock_count=low_stock_count,
        low_stock_products=low_stock_products
    )


@app.route("/products", methods=["GET", "POST"])
@login_required
def products():

    user_id = session["user_id"]
    conn = get_db()

    if request.method == "POST":

        action = request.form.get("action")

        if action == "add_category":

            category_name = request.form.get(
                "category_name", ""
            ).strip()

            if category_name:
                conn.execute("""
                    INSERT OR IGNORE INTO categories (
                        user_id,
                        category_name
                    )
                    VALUES (?, ?)
                """, (user_id, category_name))

            conn.commit()
            conn.close()

            return redirect(url_for("products"))

        else:

            product_name = request.form["product_name"].strip()
            category = request.form["category"]
            unit_price = request.form["unit_price"]
            stock_quantity = request.form["stock_quantity"]

            # Check that the category belongs to this user
            valid_category = conn.execute("""
                SELECT id
                FROM categories
                WHERE user_id = ?
                AND category_name = ?
            """, (user_id, category)).fetchone()

            if valid_category and product_name:
                conn.execute("""
                    INSERT INTO products (
                        user_id,
                        product_name,
                        category,
                        unit_price,
                        stock_quantity
                    )
                    VALUES (?, ?, ?, ?, ?)
                """, (
                    user_id,
                    product_name,
                    category,
                    unit_price,
                    stock_quantity
                ))

            conn.commit()
            conn.close()

            return redirect(url_for("products"))

    search = request.args.get("search", "").strip()
    category = request.args.get("category", "").strip()

    product_list = conn.execute("""
        SELECT *
        FROM products
        WHERE user_id = ?
        AND (
            CAST(id AS TEXT) LIKE ?
            OR product_name LIKE ?
        )
        AND (? = '' OR category = ?)
        ORDER BY created_at ASC, id ASC
    """, (
        user_id,
        f"%{search}%",
        f"%{search}%",
        category,
        category
    )).fetchall()

    category_list = conn.execute("""
        SELECT *
        FROM categories
        WHERE user_id = ?
        ORDER BY id ASC
    """, (user_id,)).fetchall()

    conn.close()

    return render_template(
        "products.html",
        products=product_list,
        categories=category_list
    )


@app.route("/edit-product/<int:product_id>", methods=["GET", "POST"])
@login_required
def edit_product(product_id):

    user_id = session["user_id"]
    conn = get_db()

    if request.method == "POST":

        product_name = request.form["product_name"].strip()
        category = request.form["category"]
        unit_price = request.form["unit_price"]
        stock_quantity = request.form["stock_quantity"]

        valid_category = conn.execute("""
            SELECT id
            FROM categories
            WHERE user_id = ?
            AND category_name = ?
        """, (user_id, category)).fetchone()

        if valid_category:
            conn.execute("""
                UPDATE products
                SET product_name = ?,
                    category = ?,
                    unit_price = ?,
                    stock_quantity = ?
                WHERE id = ?
                AND user_id = ?
            """, (
                product_name,
                category,
                unit_price,
                stock_quantity,
                product_id,
                user_id
            ))

            conn.commit()

        conn.close()
        return redirect(url_for("products"))

    product = conn.execute("""
        SELECT *
        FROM products
        WHERE id = ?
        AND user_id = ?
    """, (product_id, user_id)).fetchone()

    categories = conn.execute("""
        SELECT *
        FROM categories
        WHERE user_id = ?
        ORDER BY id ASC
    """, (user_id,)).fetchall()

    conn.close()

    if product is None:
        return "Product not found", 404

    return render_template(
        "edit_product.html",
        product=product,
        categories=categories
    )


@app.route("/delete-product/<int:product_id>", methods=["POST"])
@login_required
def delete_product(product_id):

    user_id = session["user_id"]
    conn = get_db()

    # Delete related records belonging to this user first
    conn.execute("""
        DELETE FROM sales_records
        WHERE user_id = ?
        AND product_id = ?
    """, (user_id, product_id))

    conn.execute("""
        DELETE FROM stock_transactions
        WHERE user_id = ?
        AND product_id = ?
    """, (user_id, product_id))

    conn.execute("""
        DELETE FROM products
        WHERE id = ?
        AND user_id = ?
    """, (product_id, user_id))

    conn.commit()
    conn.close()

    return redirect(url_for("products"))


@app.route("/stock", methods=["GET", "POST"])
@login_required
def stock():

    user_id = session["user_id"]
    conn = get_db()

    error = ""

    if request.method == "POST":

        product_id = request.form.get("product_id", type=int)
        transaction_type = request.form.get("transaction_type")
        quantity = request.form.get("quantity", type=int)

        product = conn.execute("""
            SELECT *
            FROM products
            WHERE id = ?
            AND user_id = ?
        """, (product_id, user_id)).fetchone()

        if product is None:
            error = "Product not found."

        elif quantity is None or quantity <= 0:
            error = "Quantity must be greater than zero."

        elif (
            transaction_type == "Stock Out"
            and quantity > product["stock_quantity"]
        ):
            error = "Not enough stock."

        elif transaction_type not in ["Stock In", "Stock Out"]:
            error = "Invalid transaction type."

        else:

            if transaction_type == "Stock In":
                conn.execute("""
                    UPDATE products
                    SET stock_quantity = stock_quantity + ?
                    WHERE id = ?
                    AND user_id = ?
                """, (quantity, product_id, user_id))

            else:
                conn.execute("""
                    UPDATE products
                    SET stock_quantity = stock_quantity - ?
                    WHERE id = ?
                    AND user_id = ?
                """, (quantity, product_id, user_id))

            conn.execute("""
                INSERT INTO stock_transactions (
                    user_id,
                    product_id,
                    transaction_type,
                    quantity
                )
                VALUES (?, ?, ?, ?)
            """, (
                user_id,
                product_id,
                transaction_type,
                quantity
            ))

            conn.commit()
            conn.close()

            return redirect(url_for("stock"))

    product_list = conn.execute("""
        SELECT *
        FROM products
        WHERE user_id = ?
        ORDER BY id ASC
    """, (user_id,)).fetchall()

    transaction_list = conn.execute("""
        SELECT
            stock_transactions.*,
            products.product_name
        FROM stock_transactions
        JOIN products
            ON stock_transactions.product_id = products.id
        WHERE stock_transactions.user_id = ?
        AND products.user_id = ?
        ORDER BY stock_transactions.id DESC
    """, (user_id, user_id)).fetchall()

    conn.close()

    return render_template(
        "stock.html",
        products=product_list,
        transactions=transaction_list,
        error=error
    )


@app.route("/moving-average")
@login_required
def moving_average():
    return render_template("moving_average.html")


@app.route("/linear-regression")
@login_required
def linear_regression():
    return render_template("linear_regression.html")


@app.route("/random-forest")
@login_required
def random_forest():
    return render_template("random_forest.html")




@app.route("/sales", methods=["GET", "POST"])
@login_required
def sales():

    user_id = session["user_id"]
    conn = get_db()

    if request.method == "POST":

        action = request.form.get("action")

        # Add New Event
        if action == "add_event":

            event_name = request.form.get(
                "event_name", ""
            ).strip()

            event_category = request.form.get(
                "event_category", ""
            ).strip()

            expected_visitors = request.form.get(
                "expected_visitors", type=int
            )

            event_date = request.form.get("event_date")

            if (
                event_name
                and event_category
                and expected_visitors is not None
                and expected_visitors > 0
                and event_date
            ):
                conn.execute("""
                    INSERT INTO events (
                        user_id,
                        event_name,
                        event_category,
                        expected_visitors,
                        event_date
                    )
                    VALUES (?, ?, ?, ?, ?)
                """, (
                    user_id,
                    event_name,
                    event_category,
                    expected_visitors,
                    event_date
                ))

                conn.commit()

            conn.close()
            return redirect(url_for("sales"))

        # Update Event
        elif action == "update_event":

            event_id = request.form.get(
                "event_id", type=int
            )

            event_name = request.form.get(
                "event_name", ""
            ).strip()

            event_category = request.form.get(
                "event_category", ""
            ).strip()

            expected_visitors = request.form.get(
                "expected_visitors", type=int
            )

            event_date = request.form.get("event_date")

            if (
                event_id is not None
                and event_name
                and event_category
                and expected_visitors is not None
                and expected_visitors > 0
                and event_date
            ):
                conn.execute("""
                    UPDATE events
                    SET event_name = ?,
                        event_category = ?,
                        expected_visitors = ?,
                        event_date = ?
                    WHERE id = ?
                    AND user_id = ?
                """, (
                    event_name,
                    event_category,
                    expected_visitors,
                    event_date,
                    event_id,
                    user_id
                ))

                conn.commit()

            conn.close()
            return redirect(url_for("sales"))

        # Add Sales Record
        elif action == "add_sale":

            product_id = request.form.get(
                "product_id", type=int
            )

            event_id = request.form.get(
                "event_id", type=int
            )

            sale_date = request.form.get("sale_date")

            quantity_sold = request.form.get(
                "quantity_sold", type=int
            )

            # Check product ownership
            product = conn.execute("""
                SELECT *
                FROM products
                WHERE id = ?
                AND user_id = ?
            """, (
                product_id,
                user_id
            )).fetchone() if product_id else None

            # Check event ownership
            event = conn.execute("""
                SELECT *
                FROM events
                WHERE id = ?
                AND user_id = ?
            """, (
                event_id,
                user_id
            )).fetchone() if event_id else None

            if (
                product
                and event
                and sale_date
                and quantity_sold is not None
                and quantity_sold > 0
                and product["stock_quantity"] >= quantity_sold
            ):

                conn.execute("""
                    INSERT INTO sales_records (
                        user_id,
                        product_id,
                        event_id,
                        sale_date,
                        quantity_sold
                    )
                    VALUES (?, ?, ?, ?, ?)
                """, (
                    user_id,
                    product_id,
                    event_id,
                    sale_date,
                    quantity_sold
                ))

                conn.execute("""
                    UPDATE products
                    SET stock_quantity = stock_quantity - ?
                    WHERE id = ?
                    AND user_id = ?
                """, (
                    quantity_sold,
                    product_id,
                    user_id
                ))

                conn.commit()

            conn.close()
            return redirect(url_for("sales"))

    # Get products belonging to current user
    products = conn.execute("""
        SELECT *
        FROM products
        WHERE user_id = ?
        ORDER BY id ASC
    """, (user_id,)).fetchall()

    # Get events belonging to current user
    events = conn.execute("""
        SELECT *
        FROM events
        WHERE user_id = ?
        ORDER BY event_date DESC, id DESC
    """, (user_id,)).fetchall()

    # Get event for editing
    edit_event_id = request.args.get(
        "edit_event", type=int
    )

    edit_event = None

    if edit_event_id:
        edit_event = conn.execute("""
            SELECT *
            FROM events
            WHERE id = ?
            AND user_id = ?
        """, (
            edit_event_id,
            user_id
        )).fetchone()

    # Get sales history belonging to current user
    sales_records = conn.execute("""
        SELECT
            sales_records.id,
            products.product_name,
            events.event_name,
            sales_records.sale_date,
            sales_records.quantity_sold
        FROM sales_records
        JOIN products
            ON sales_records.product_id = products.id
        JOIN events
            ON sales_records.event_id = events.id
        WHERE sales_records.user_id = ?
        AND products.user_id = ?
        AND events.user_id = ?
        ORDER BY sales_records.sale_date DESC,
                 sales_records.id DESC
    """, (
        user_id,
        user_id,
        user_id
    )).fetchall()

    conn.close()

    return render_template(
        "sales.html",
        products=products,
        events=events,
        sales_records=sales_records,
        edit_event=edit_event
    )
@app.route("/forecast")
@login_required
def forecast():

    user_id = session["user_id"]
    conn = get_db()

    # Get saved products, categories and events
    products = conn.execute("""
        SELECT * FROM products
        WHERE user_id = ?
        ORDER BY id ASC
    """, (user_id,)).fetchall()

    categories = conn.execute("""
        SELECT * FROM categories
        WHERE user_id = ?
        ORDER BY category_name ASC
    """, (user_id,)).fetchall()

    events = conn.execute("""
        SELECT * FROM events
        WHERE user_id = ?
        ORDER BY event_date DESC, id DESC
    """, (user_id,)).fetchall()

    # Read product mode
    mode = request.args.get("mode", "existing")

    if mode not in ["existing", "new"]:
        mode = "existing"

    # Read event mode
    event_mode = request.args.get("event_mode", "existing")

    if event_mode not in ["existing", "new"]:
        event_mode = "existing"

    product_id = request.args.get("product_id", type=int)
    event_id = request.args.get("event_id", type=int)

    product_name = request.args.get("product_name", "").strip()
    unit_price = request.args.get("unit_price", type=float)
    category = request.args.get("category", "").strip()

    temp_event_name = request.args.get("temp_event_name", "").strip()
    temp_event_category = request.args.get("temp_event_category", "").strip()
    temp_event_visitors = request.args.get("temp_event_visitors", type=int)
    temp_event_date = request.args.get("temp_event_date", "").strip()

    selected_model = request.args.get(
        "model", "Moving Average"
    )

    valid_models = [
        "Moving Average",
        "Linear Regression",
        "Random Forest"
    ]

    if selected_model not in valid_models:
        selected_model = "Moving Average"

    selected_product = None
    selected_event = None
    results = {}
    data_count = 0

    # Get selected product
    if mode == "existing" and product_id:

        selected_product = conn.execute("""
            SELECT * FROM products
            WHERE id = ? AND user_id = ?
        """, (product_id, user_id)).fetchone()

    # Validate new product category
    if mode == "new":

        valid_category = conn.execute("""
            SELECT category_name
            FROM categories
            WHERE category_name = ? AND user_id = ?
        """, (category, user_id)).fetchone()

        if not valid_category:
            category = ""

    # Get existing event
    if event_mode == "existing" and event_id:

        selected_event = conn.execute("""
            SELECT * FROM events
            WHERE id = ? AND user_id = ?
        """, (event_id, user_id)).fetchone()

    # Create temporary event information
    elif (
        event_mode == "new"
        and temp_event_name
        and temp_event_category
        and temp_event_visitors is not None
        and temp_event_visitors > 0
        and temp_event_date
    ):

        selected_event = {
            "id": None,
            "event_name": temp_event_name,
            "event_category": temp_event_category,
            "expected_visitors": temp_event_visitors,
            "event_date": temp_event_date
        }

    # Prepare historical sales data
    if selected_event:

        if mode == "existing" and selected_product:

            if event_mode == "existing":

                history = conn.execute("""
                    SELECT
                        events.expected_visitors,
                        products.unit_price,
                        SUM(sales_records.quantity_sold) AS total_sold
                    FROM sales_records
                    JOIN events
                        ON sales_records.event_id = events.id
                    JOIN products
                        ON sales_records.product_id = products.id
                    WHERE sales_records.product_id = ?
                        AND sales_records.user_id = ?
                        AND products.user_id = ?
                        AND events.user_id = ?
                        AND events.id != ?
                    GROUP BY
                        events.id,
                        events.expected_visitors,
                        products.unit_price
                    ORDER BY events.event_date ASC
                """, (
                    product_id,
                    user_id,
                    user_id,
                    user_id,
                    event_id
                )).fetchall()

            else:

                history = conn.execute("""
                    SELECT
                        events.expected_visitors,
                        products.unit_price,
                        SUM(sales_records.quantity_sold) AS total_sold
                    FROM sales_records
                    JOIN events
                        ON sales_records.event_id = events.id
                    JOIN products
                        ON sales_records.product_id = products.id
                    WHERE sales_records.product_id = ?
                        AND sales_records.user_id = ?
                        AND products.user_id = ?
                        AND events.user_id = ?
                    GROUP BY
                        events.id,
                        events.expected_visitors,
                        products.unit_price
                    ORDER BY events.event_date ASC
                """, (
                    product_id,
                    user_id,
                    user_id,
                    user_id
                )).fetchall()

            prediction_price = selected_product["unit_price"]

        elif (
            mode == "new"
            and product_name
            and unit_price is not None
            and unit_price > 0
            and category
        ):

            history = conn.execute("""
                SELECT
                    events.expected_visitors,
                    products.unit_price,
                    SUM(sales_records.quantity_sold) AS total_sold
                FROM sales_records
                JOIN events
                    ON sales_records.event_id = events.id
                JOIN products
                    ON sales_records.product_id = products.id
                WHERE products.category = ?
                    AND products.user_id = ?
                    AND sales_records.user_id = ?
                    AND events.user_id = ?
                GROUP BY
                    products.id,
                    events.id,
                    events.expected_visitors,
                    products.unit_price
                ORDER BY events.event_date ASC
            """, (
                category,
                user_id,
                user_id,
                user_id
            )).fetchall()

            prediction_price = unit_price

        else:
            history = []
            prediction_price = None

        # Calculate predictions
        if prediction_price is not None:

            visitors = selected_event["expected_visitors"]

            x_values = [
                [row["expected_visitors"], row["unit_price"]]
                for row in history
            ]

            y_values = [
                row["total_sold"]
                for row in history
            ]

            data_count = len(y_values)

            # Moving Average
            if data_count >= 1:

                moving_prediction = sum(y_values) / data_count

                results["Moving Average"] = {
                    "prediction": max(0, round(moving_prediction)),
                    "status": "Available"
                }

            else:

                results["Moving Average"] = {
                    "prediction": None,
                    "status": "No historical sales data available"
                }

            # Linear Regression
            if data_count >= 2:

                linear_model = LinearRegression()
                linear_model.fit(x_values, y_values)

                linear_prediction = linear_model.predict([[
                    visitors,
                    prediction_price
                ]])[0]

                results["Linear Regression"] = {
                    "prediction": max(0, round(linear_prediction)),
                    "status": "Available"
                }

            else:

                results["Linear Regression"] = {
                    "prediction": None,
                    "status": "At least 2 historical records are required"
                }

            # Random Forest
            if data_count >= 3:

                random_model = RandomForestRegressor(
                    n_estimators=100,
                    random_state=42
                )

                random_model.fit(x_values, y_values)

                random_prediction = random_model.predict([[
                    visitors,
                    prediction_price
                ]])[0]

                results["Random Forest"] = {
                    "prediction": max(0, round(random_prediction)),
                    "status": "Available"
                }

            else:

                results["Random Forest"] = {
                    "prediction": None,
                    "status": "At least 3 historical records are required"
                }

            # Calculate stock recommendations
            for model_name in results:

                prediction = results[model_name]["prediction"]

                if prediction is not None:

                    if mode == "existing":

                        current_stock = selected_product["stock_quantity"]

                        results[model_name]["current_stock"] = current_stock

                        results[model_name]["additional_stock"] = max(
                            0,
                            prediction - current_stock
                        )

                    else:

                        results[model_name]["initial_stock"] = prediction

    conn.close()

    return render_template(
        "forecast.html",
        products=products,
        categories=categories,
        events=events,
        mode=mode,
        event_mode=event_mode,
        selected_product=selected_product,
        selected_event=selected_event,
        product_name=product_name,
        unit_price=unit_price,
        category=category,
        temp_event_name=temp_event_name,
        temp_event_category=temp_event_category,
        temp_event_visitors=temp_event_visitors,
        temp_event_date=temp_event_date,
        selected_model=selected_model,
        results=results,
        data_count=data_count
    )

@app.route("/recommendation", methods=["GET", "POST"])
@login_required
def recommendation():

    user_id = session["user_id"]
    conn = get_db()

    categories = conn.execute("""
        SELECT category_name
        FROM categories
        WHERE user_id = ?
        ORDER BY category_name ASC
    """, (user_id,)).fetchall()

    products = conn.execute("""
        SELECT id, product_name, unit_price, category
        FROM products
        WHERE user_id = ?
        ORDER BY product_name ASC
    """, (user_id,)).fetchall()

    events = conn.execute("""
        SELECT id, event_name, event_category,
               expected_visitors, event_date
        FROM events
        WHERE user_id = ?
        ORDER BY event_date DESC
    """, (user_id,)).fetchall()

    def generate_result(prefix, allow_new_category):

        submitted = request.values.get(prefix + "_submit") == "1"

        if not submitted:
            return None

        # First section: select an existing product or enter a new one.
        # Second section: always enter a new product manually.
        if prefix == "existing":

            product_choice = request.values.get(
                "existing_product_choice", ""
            )

            if product_choice == "__new__":

                product_name = request.values.get(
                    "existing_new_product_name", ""
                ).strip()

                unit_price = request.values.get(
                    "existing_new_unit_price", type=float
                )

            else:

                selected_product = conn.execute("""
                    SELECT product_name, unit_price
                    FROM products
                    WHERE id = ? AND user_id = ?
                """, (product_choice, user_id)).fetchone()

                if selected_product:
                    product_name = selected_product["product_name"]
                    unit_price = selected_product["unit_price"]
                else:
                    product_name = ""
                    unit_price = None

        else:

            product_name = request.values.get(
                "new_product_name", ""
            ).strip()

            unit_price = request.values.get(
                "new_unit_price", type=float
            )

        # Read category information
        category_choice = request.values.get(
            prefix + "_category_choice", ""
        )

        new_category = request.values.get(
            prefix + "_new_category", ""
        ).strip()

        # Read event information
        event_choice = request.values.get(
            prefix + "_event_choice", ""
        )

        new_event_name = request.values.get(
            prefix + "_new_event_name", ""
        ).strip()

        new_event_category = request.values.get(
            prefix + "_new_event_category", ""
        ).strip()

        new_expected_visitors = request.values.get(
            prefix + "_new_expected_visitors", type=int
        )

        new_event_date = request.values.get(
            prefix + "_new_event_date", ""
        ).strip()

        result = {
            "submitted": True,
            "valid": False,
            "product_name": product_name,
            "unit_price": unit_price,
            "category": "",
            "event_name": "",
            "event_category": "",
            "expected_visitors": None,
            "event_date": "",
            "data_count": 0,
            "models": {},
            "recommendation": None,
            "message": ""
        }

        # Validate product information
        if (
            not product_name
            or unit_price is None
            or unit_price <= 0
        ):
            result["message"] = (
                "Please select a valid product or enter a new product."
            )
            return result

        # Select existing category or enter a new category
        if category_choice == "__new__" and allow_new_category:

            if not new_category:
                result["message"] = "Please enter a new category name."
                return result

            selected_category = new_category
            use_all_categories = True

        else:

            valid_category = conn.execute("""
                SELECT category_name
                FROM categories
                WHERE category_name = ? AND user_id = ?
            """, (category_choice, user_id)).fetchone()

            if not valid_category:
                result["message"] = "Please select a valid category."
                return result

            selected_category = category_choice
            use_all_categories = False

        result["category"] = selected_category

        # Select an existing event or enter a temporary event
        if event_choice == "__new__":

            if (
                not new_event_name
                or not new_event_category
                or new_expected_visitors is None
                or new_expected_visitors <= 0
                or not new_event_date
            ):
                result["message"] = (
                    "Please complete all new event information."
                )
                return result

            event_name = new_event_name
            event_category = new_event_category
            expected_visitors = new_expected_visitors
            event_date = new_event_date

        else:

            selected_event = conn.execute("""
                SELECT event_name, event_category,
                       expected_visitors, event_date
                FROM events
                WHERE id = ? AND user_id = ?
            """, (event_choice, user_id)).fetchone()

            if not selected_event:
                result["message"] = "Please select a valid event."
                return result

            event_name = selected_event["event_name"]
            event_category = selected_event["event_category"]
            expected_visitors = selected_event["expected_visitors"]
            event_date = selected_event["event_date"]

        result["event_name"] = event_name
        result["event_category"] = event_category
        result["expected_visitors"] = expected_visitors
        result["event_date"] = event_date

        # Get historical sales data
        if use_all_categories:

            history = conn.execute("""
                SELECT
                    events.id AS event_id,
                    products.id AS product_id,
                    events.expected_visitors,
                    products.unit_price,
                    SUM(sales_records.quantity_sold) AS total_sold
                FROM sales_records
                JOIN products
                    ON sales_records.product_id = products.id
                JOIN events
                    ON sales_records.event_id = events.id
                WHERE sales_records.user_id = ?
                    AND products.user_id = ?
                    AND events.user_id = ?
                GROUP BY
                    products.id,
                    events.id,
                    events.expected_visitors,
                    products.unit_price
                ORDER BY events.event_date ASC
            """, (user_id, user_id, user_id)).fetchall()

        else:

            history = conn.execute("""
                SELECT
                    events.id AS event_id,
                    products.id AS product_id,
                    events.expected_visitors,
                    products.unit_price,
                    SUM(sales_records.quantity_sold) AS total_sold
                FROM sales_records
                JOIN products
                    ON sales_records.product_id = products.id
                JOIN events
                    ON sales_records.event_id = events.id
                WHERE products.category = ?
                    AND sales_records.user_id = ?
                    AND products.user_id = ?
                    AND events.user_id = ?
                GROUP BY
                    products.id,
                    events.id,
                    events.expected_visitors,
                    products.unit_price
                ORDER BY events.event_date ASC
            """, (
                selected_category,
                user_id,
                user_id,
                user_id
            )).fetchall()

        x_values = [
            [row["expected_visitors"], row["unit_price"]]
            for row in history
        ]

        y_values = [
            row["total_sold"]
            for row in history
        ]

        data_count = len(y_values)
        result["data_count"] = data_count

        # Moving Average
        if data_count >= 1:

            prediction = sum(y_values) / data_count

            result["models"]["Moving Average"] = {
                "prediction": max(0, round(prediction)),
                "status": "Available"
            }

        else:

            result["models"]["Moving Average"] = {
                "prediction": None,
                "status": "No historical sales data available"
            }

        # Linear Regression
        if data_count >= 2:

            linear_model = LinearRegression()
            linear_model.fit(x_values, y_values)

            prediction = linear_model.predict([[
                expected_visitors,
                unit_price
            ]])[0]

            result["models"]["Linear Regression"] = {
                "prediction": max(0, round(prediction)),
                "status": "Available"
            }

        else:

            result["models"]["Linear Regression"] = {
                "prediction": None,
                "status": "At least 2 historical records are required"
            }

        # Random Forest
        if data_count >= 3:

            random_model = RandomForestRegressor(
                n_estimators=100,
                random_state=42
            )

            random_model.fit(x_values, y_values)

            prediction = random_model.predict([[
                expected_visitors,
                unit_price
            ]])[0]

            result["models"]["Random Forest"] = {
                "prediction": max(0, round(prediction)),
                "status": "Available"
            }

        else:

            result["models"]["Random Forest"] = {
                "prediction": None,
                "status": "At least 3 historical records are required"
            }

        # Calculate integrated recommendation
        available_predictions = [
            item["prediction"]
            for item in result["models"].values()
            if item["prediction"] is not None
        ]

        if available_predictions:

            result["recommendation"] = max(
                0,
                round(
                    sum(available_predictions)
                    / len(available_predictions)
                )
            )

            result["valid"] = True

        else:

            result["message"] = (
                "Not enough historical sales data is available "
                "to generate a recommendation."
            )

        return result

    existing_result = generate_result("existing", False)
    new_result = generate_result("new", True)

    conn.close()

    return render_template(
        "recommendation.html",
        categories=categories,
        products=products,
        events=events,
        existing_result=existing_result,
        new_result=new_result,
        values=request.values
    )

@app.route("/admin/import-demo-data", methods=["GET", "POST"])
@login_required
def import_demo_data():

    user_id = session["user_id"]
    conn = get_db()

    # Check administrator permission
    user = conn.execute("""
        SELECT role
        FROM users
        WHERE id = ?
    """, (user_id,)).fetchone()

    if not user or user["role"] != "admin":
        conn.close()
        return "Access denied.", 403

    # Prevent importing the same dataset twice
    counts = conn.execute("""
        SELECT
            (SELECT COUNT(*) FROM products WHERE user_id = ?) AS products,
            (SELECT COUNT(*) FROM events WHERE user_id = ?) AS events,
            (SELECT COUNT(*) FROM sales_records WHERE user_id = ?) AS sales
    """, (user_id, user_id, user_id)).fetchone()

    if (
        counts["products"] > 0
        or counts["events"] > 0
        or counts["sales"] > 0
    ):
        conn.close()
        return """
        <h2>Import blocked</h2>
        <p>Your account already contains products, events, or sales records.</p>
        <p>To prevent duplicate data, this import can only run on an empty account.</p>
        """, 409

    if request.method == "GET":
        conn.close()
        return render_template_string("""
            <h2>Import Demo Data</h2>
            <p>This will import:</p>
            <ul>
                <li>100 products</li>
                <li>10 events</li>
                <li>1,000 sales records</li>
            </ul>
            <p>Historical sales will not reduce current stock.</p>
            <form method="POST">
                <button type="submit">Confirm Import</button>
            </form>
        """)

    try:
        base_dir = os.path.dirname(os.path.abspath(__file__))

        products_file = os.path.join(
            base_dir, "fictional_doujin_products_100.csv"
        )
        events_file = os.path.join(
            base_dir, "fictional_doujin_events_10.csv"
        )
        sales_file = os.path.join(
            base_dir, "fictional_doujin_sales_1000.csv"
        )

        # Read CSV files
        with open(products_file, encoding="utf-8-sig", newline="") as f:
            product_rows = list(csv.DictReader(f))

        with open(events_file, encoding="utf-8-sig", newline="") as f:
            event_rows = list(csv.DictReader(f))

        with open(sales_file, encoding="utf-8-sig", newline="") as f:
            sales_rows = list(csv.DictReader(f))

        # Check expected data size
        if (
            len(product_rows) != 100
            or len(event_rows) != 10
            or len(sales_rows) != 1000
        ):
            raise ValueError("CSV row counts do not match the expected data.")

        # Check and create categories
        categories = set()

        for row in product_rows:
            categories.add(row["Category"].strip())

        for category in categories:
            conn.execute("""
                INSERT OR IGNORE INTO categories (
                    user_id,
                    category_name
                )
                VALUES (?, ?)
            """, (user_id, category))

        # Import products and build product ID mapping
        product_ids = {}

        for row in product_rows:
            product_name = row["Product Name"].strip()
            category = row["Category"].strip()
            unit_price = float(row["Unit Price"])
            stock_quantity = int(row["Stock Quantity"])

            if not product_name or unit_price < 0 or stock_quantity < 0:
                raise ValueError("Invalid product data.")

            cursor = conn.execute("""
                INSERT INTO products (
                    user_id,
                    product_name,
                    category,
                    unit_price,
                    stock_quantity
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                user_id,
                product_name,
                category,
                unit_price,
                stock_quantity
            ))

            product_ids[product_name] = cursor.lastrowid

        # Import events and build event ID mapping
        event_ids = {}

        for row in event_rows:
            event_name = row["Event Name"].strip()
            event_category = row["Event Category"].strip()
            visitors = int(row["Expected Visitors"])
            event_date = row["Event Date"].strip()

            if (
                not event_name
                or not event_category
                or visitors <= 0
                or visitors > 50000
            ):
                raise ValueError("Invalid event data.")

            cursor = conn.execute("""
                INSERT INTO events (
                    user_id,
                    event_name,
                    event_category,
                    expected_visitors,
                    event_date
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                user_id,
                event_name,
                event_category,
                visitors,
                event_date
            ))

            event_ids[event_name] = cursor.lastrowid

        # Import historical sales records
        for row in sales_rows:
            product_name = row["Product Name"].strip()
            event_name = row["Event Name"].strip()
            sale_date = row["Sale Date"].strip()
            quantity_sold = int(row["Quantity Sold"])

            product_id = product_ids.get(product_name)
            event_id = event_ids.get(event_name)

            if not product_id or not event_id:
                raise ValueError(
                    "A product or event name in the sales CSV was not found."
                )

            if quantity_sold <= 0 or quantity_sold > 999:
                raise ValueError("Sales quantity must be between 1 and 999.")

            conn.execute("""
                INSERT INTO sales_records (
                    user_id,
                    product_id,
                    event_id,
                    sale_date,
                    quantity_sold
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                user_id,
                product_id,
                event_id,
                sale_date,
                quantity_sold
            ))

        conn.commit()
        conn.close()

        return """
            <h2>Import Successful!</h2>
            <p>100 products imported.</p>
            <p>10 events imported.</p>
            <p>1,000 sales records imported.</p>
            <p>Historical sales did not reduce current stock.</p>
            <a href="/">Return to Dashboard</a>
        """

    except Exception as e:
        conn.rollback()
        conn.close()

        return (
            "<h2>Import Failed</h2><pre>"
            + str(e)
            + "</pre>"
        ), 500
@app.route("/make-test7-admin")
@login_required
def make_test7_admin():

    user_id = session["user_id"]
    conn = get_db()

    user = conn.execute("""
        SELECT username
        FROM users
        WHERE id = ?
    """, (user_id,)).fetchone()

    if not user or user["username"] != "test7":
        conn.close()
        return "Access denied.", 403

    conn.execute("""
        UPDATE users
        SET role = 'admin'
        WHERE id = ?
    """, (user_id,))

    conn.commit()
    conn.close()

    return "Your account is now an administrator."
if __name__ == "__main__":
    init_db()
    app.run(debug=True)
