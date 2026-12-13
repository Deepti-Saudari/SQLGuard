"""Create the built-in SQLite database used for the SQLGuard demo and smoke checks."""
from __future__ import annotations

import sqlite3
from pathlib import Path


DEMO_SQL = """
PRAGMA foreign_keys = ON;
CREATE TABLE customers (
    id INTEGER PRIMARY KEY,
    name TEXT,
    email TEXT,
    country TEXT,
    created_at TEXT
);
CREATE TABLE orders (
    id INTEGER PRIMARY KEY,
    customer_id INTEGER,
    order_date TEXT,
    amount REAL,
    status TEXT,
    coupon_code TEXT,
    FOREIGN KEY (customer_id) REFERENCES customers(id)
);
CREATE TABLE products (
    id INTEGER PRIMARY KEY,
    sku TEXT,
    name TEXT,
    category TEXT,
    price REAL,
    active INTEGER
);
CREATE TABLE order_items (
    id INTEGER PRIMARY KEY,
    order_id INTEGER,
    product_id INTEGER,
    quantity INTEGER,
    unit_price REAL
);
CREATE TABLE support_tickets (
    id INTEGER PRIMARY KEY,
    customer_id INTEGER,
    opened_at TEXT,
    closed_at TEXT,
    priority TEXT,
    message TEXT
);
CREATE TABLE empty_import (source_row INTEGER, raw_value TEXT);
CREATE TABLE monthly_targets (
    month TEXT,
    region TEXT,
    target REAL,
    PRIMARY KEY (month, region)
);

INSERT INTO customers VALUES
(1, 'Asha Rao', 'asha@example.test', 'India', '2023-08-14'),
(2, 'Ravi Shah', 'ravi@example.test', 'India', '2024-02-02'),
(3, 'Maya Chen', 'maya@example.test', 'Singapore', '2024-06-19'),
(4, 'Noah Williams', 'noah@example.test', 'United States', '2022-11-05'),
(5, 'Isha Patel', NULL, 'India', '2025-01-10'),
(6, 'Arjun Mehta', 'arjun@example.test', 'India', '2025-03-22'),
(7, 'Zoë O’Neil', 'zoe@example.test', 'Ireland', '2025-03-30'),
(8, '  whitespace name  ', 'odd@example.test', NULL, NULL),
(9, 'Duplicate Email A', 'shared@example.test', 'India', '2024-01-01'),
(10, 'Duplicate Email B', 'shared@example.test', 'India', '2024-01-02');

INSERT INTO orders VALUES
(101, 1, '2024-12-20', 75.50, 'shipped', NULL),
(102, 1, '2025-01-15', 120.00, 'shipped', 'NEWYEAR'),
(103, 1, '2025-04-03', 44.25, 'shipped', 'SPRING'),
(104, 2, '2025-02-18', 89.99, 'pending', NULL),
(105, 3, '2025-05-11', 210.00, 'shipped', 'GLOBAL'),
(106, 4, '2025-07-29', 32.00, 'cancelled', NULL),
(107, 5, '2025-08-09', 64.00, 'shipped', 'WELCOME'),
(108, 6, '2026-01-06', 155.00, 'shipped', NULL),
(109, 2, '2025-02-18', 89.99, 'shipped', NULL),
(110, 7, 'not-a-date', -4.50, 'refunded', 'BAD-DATE'),
(111, NULL, NULL, NULL, NULL, NULL);

INSERT INTO products VALUES
(1, 'SKU-001', 'Laptop', 'Electronics', 999.99, 1),
(2, 'SKU-002', 'Mouse', 'Electronics', 24.50, 1),
(3, 'SKU-003', 'Tea', 'Grocery', 8.25, 1),
(4, 'SKU-004', 'Retired Item', 'Other', 0.00, 0),
(5, 'SKU-005', 'Mystery Box', NULL, NULL, 1),
(6, 'SKU-006', 'Duplicate SKU One', 'Other', 10.00, 1),
(7, 'SKU-006', 'Duplicate SKU Two', 'Other', 12.00, 1);

INSERT INTO order_items VALUES
(1, 102, 1, 1, 999.99), (2, 102, 2, 2, 24.50),
(3, 103, 3, 5, 8.25), (4, 104, 2, 1, 24.50),
(5, 105, 1, 1, 999.99), (6, 107, 5, 1, 0.00),
(7, 107, 3, 3, 8.25), (8, 109, 2, 2, 24.50);

INSERT INTO support_tickets VALUES
(1, 1, '2025-01-02 09:15:00', '2025-01-02 10:00:00', 'low', 'Delivery status?'),
(2, 1, '2025-03-01 23:55:00', NULL, 'high', 'Package not received'),
(3, 2, '2025-03-01 00:05:00', '2025-03-04 12:00:00', 'medium', 'Payment question'),
(4, 7, '2025-03-02 08:00:00', '2025-03-02 08:30:00', 'low', 'Contains Unicode: café ☕'),
(5, NULL, '2025-03-02 08:00:00', NULL, 'unknown', 'Orphan ticket');

INSERT INTO monthly_targets VALUES
('2025-01', 'India', 1000.00), ('2025-01', 'Global', 5000.00),
('2025-02', 'India', 1200.00), ('2025-03', 'India', 0.00),
('2025-04', 'India', NULL);
"""


def create_demo_database(path: str | Path) -> Path:
    """Create or refresh the deterministic, deliberately varied demo database."""
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".tmp")
    temporary.unlink(missing_ok=True)
    try:
        connection = sqlite3.connect(temporary)
        try:
            connection.executescript(DEMO_SQL)
            connection.commit()
        finally:
            connection.close()
        temporary.replace(destination)
    finally:
        temporary.unlink(missing_ok=True)
    return destination
