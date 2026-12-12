
import sqlite3
import shutil
import os
from datetime import datetime

DB_NAME = "products.db"

# 1. Back up the old database before resetting it
if os.path.exists(DB_NAME):
    backup_name = (
        "products_backup_"
        + datetime.now().strftime("%Y%m%d_%H%M%S")
        + ".db"
    )
    shutil.copy2(DB_NAME, backup_name)
    print(f"Old database backed up as: {backup_name}")

# 2. Connect to the database
conn = sqlite3.connect(DB_NAME)
conn.execute("PRAGMA foreign_keys = ON")

# 3. Remove old tables
conn.executescript("""
DROP TABLE IF EXISTS sales_records;
DROP TABLE IF EXISTS stock_transactions;
DROP TABLE IF EXISTS products;
DROP TABLE IF EXISTS events;
DROP TABLE IF EXISTS categories;
DROP TABLE IF EXISTS users;
""")

# 4. Create users table
conn.execute("""
CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
)
""")

# 5. Create categories table
conn.execute("""
CREATE TABLE categories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    category_name TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(user_id, category_name),
    FOREIGN KEY (user_id) REFERENCES users(id)
)
""")

# 6. Create products table
conn.execute("""
CREATE TABLE products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    product_name TEXT NOT NULL,
    category TEXT NOT NULL,
    unit_price REAL NOT NULL,
    stock_quantity INTEGER NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
)
""")

# 7. Create events table
conn.execute("""
CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    event_name TEXT NOT NULL,
    event_category TEXT NOT NULL,
    expected_visitors INTEGER NOT NULL,
    event_date DATE NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
)
""")

# 8. Create stock transactions table
conn.execute("""
CREATE TABLE stock_transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    product_id INTEGER NOT NULL,
    transaction_type TEXT NOT NULL,
    quantity INTEGER NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (product_id) REFERENCES products(id)
)
""")

# 9. Create sales records table
conn.execute("""
CREATE TABLE sales_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    product_id INTEGER NOT NULL,
    event_id INTEGER NOT NULL,
    sale_date DATE NOT NULL,
    quantity_sold INTEGER NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (product_id) REFERENCES products(id),
    FOREIGN KEY (event_id) REFERENCES events(id)
)
""")

# 10. Create indexes
conn.executescript("""
CREATE INDEX idx_products_user
ON products(user_id);

CREATE INDEX idx_categories_user
ON categories(user_id);

CREATE INDEX idx_events_user
ON events(user_id);

CREATE INDEX idx_sales_user
ON sales_records(user_id);

CREATE INDEX idx_stock_user
ON stock_transactions(user_id);
""")

conn.commit()
conn.close()

print("Database reset completed.")
print("All application data tables are now empty.")
