"""Generate a multi-database SQLite benchmark corpus for training and held-out evaluation.

Creates 10 distinct domain databases under data/benchmark_dbs/ and writes labeled
(question, generated_sql, reference_sql) pairs to data/benchmark_pairs.jsonl.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path


SCHEMAS_AND_CASES: dict[str, dict] = {
    "ecommerce": {
        "ddl": """
            CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT, email TEXT, country TEXT, signup_date TEXT);
            CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, category TEXT, price REAL);
            CREATE TABLE orders (id INTEGER PRIMARY KEY, customer_id INTEGER, order_date TEXT, amount REAL, status TEXT);
            CREATE TABLE order_items (id INTEGER PRIMARY KEY, order_id INTEGER, product_id INTEGER, quantity INTEGER, unit_price REAL);

            INSERT INTO customers VALUES
            (1,'Asha','asha@test','India','2023-05-01'),
            (2,'Ravi','ravi@test','India','2024-02-10'),
            (3,'Isha','isha@test','India','2025-01-12'),
            (4,'Noah','noah@test','United States','2023-08-19'),
            (5,'Maya','maya@test','Singapore','2024-06-05'),
            (6,'Liam','liam@test','Canada','2025-02-01');

            INSERT INTO products VALUES
            (1,'Laptop','Electronics',999.0),(2,'Mouse','Electronics',25.0),
            (3,'Desk','Furniture',340.0),(4,'Chair','Furniture',180.0),
            (5,'Tea','Grocery',12.0),(6,'Lamp','Furniture',60.0);

            INSERT INTO orders VALUES
            (101,1,'2024-11-15',100.0,'shipped'),
            (102,1,'2025-01-20',120.0,'shipped'),
            (103,1,'2025-03-10',45.0,'shipped'),
            (104,2,'2025-02-14',90.0,'pending'),
            (105,3,'2025-06-01',210.0,'shipped'),
            (106,4,'2025-07-19',300.0,'shipped'),
            (107,5,'2025-08-22',50.0,'cancelled'),
            (108,6,'2024-09-05',75.0,'shipped');

            INSERT INTO order_items VALUES
            (1,102,1,1,999.0),(2,102,2,2,25.0),(3,103,5,3,12.0),
            (4,104,2,1,25.0),(5,105,3,1,340.0),(6,106,4,2,180.0);
        """,
        "cases": [
            ("How many distinct customers from India placed an order in 2025?",
             "SELECT COUNT(DISTINCT c.id) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India' AND o.order_date >= '2025-01-01' AND o.order_date < '2026-01-01'",
             [
                 ("SELECT COUNT(DISTINCT c.id) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India' AND o.order_date LIKE '2025%'", "correct"),
                 ("SELECT COUNT(DISTINCT c.id) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India' AND o.order_date >= '2025-01-01' AND o.order_date < '2026-01-01'", "correct"),
                 ("SELECT COUNT(*) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India'", "join_fanout_missing_time"),
                 ("SELECT COUNT(DISTINCT c.id) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE o.order_date >= '2025-01-01' AND o.order_date < '2026-01-01'", "missing_location"),
                 ("SELECT COUNT(DISTINCT c.id) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE o.order_date LIKE '2025%'", "missing_location"),
                 ("SELECT COUNT(DISTINCT c.id) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India' AND o.order_date LIKE '2024%'", "year_mismatch"),
             ]),
            ("List all orders from Brazil in 2025.",
             "SELECT o.id, o.amount FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'Brazil' AND o.order_date LIKE '2025%'",
             [
                 ("SELECT o.id, o.amount FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'Brazil' AND o.order_date >= '2025-01-01' AND o.order_date < '2026-01-01'", "correct"),
                 ("SELECT o.id, o.amount FROM customers c JOIN orders o ON c.id = o.customer_id WHERE o.order_date LIKE '2025%'", "missing_location"),
             ]),
            ("How many orders were placed by customers from India in 2025?",
             "SELECT COUNT(*) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India' AND o.order_date LIKE '2025%'",
             [
                 ("SELECT COUNT(o.id) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE c.country = 'India' AND o.order_date >= '2025-01-01' AND o.order_date < '2026-01-01'", "correct"),
                 ("SELECT COUNT(*) FROM customers c JOIN orders o ON c.id = o.customer_id WHERE o.order_date LIKE '2025%'", "missing_location"),
             ]),
            ("Show total order amount by customer country.",
             "SELECT c.country, SUM(o.amount) FROM customers c JOIN orders o ON c.id = o.customer_id GROUP BY c.country",
             [
                 ("SELECT c.country, SUM(o.amount) AS total_amount FROM customers c JOIN orders o ON c.id = o.customer_id GROUP BY c.country", "correct"),
                 ("SELECT c.country, SUM(o.amount) FROM customers c JOIN orders o ON c.id = o.customer_id", "unaggregated_select"),
                 ("SELECT c.country, AVG(o.amount) FROM customers c JOIN orders o ON c.id = o.customer_id GROUP BY c.country", "wrong_agg"),
             ]),
            ("Show the top 3 most expensive products.",
             "SELECT name, price FROM products ORDER BY price DESC LIMIT 3",
             [
                 ("SELECT name, price FROM products ORDER BY price DESC LIMIT 3", "correct"),
                 ("SELECT name, price FROM products ORDER BY price DESC", "missing_limit"),
                 ("SELECT name, price FROM products ORDER BY price ASC LIMIT 3", "order_direction"),
                 ("SELECT name, price FROM products ORDER BY price DESC LIMIT 5", "limit_mismatch"),
             ]),
            ("List all shipped orders with amount over 100.",
             "SELECT id, amount FROM orders WHERE status = 'shipped' AND amount > 100",
             [
                 ("SELECT id, amount FROM orders WHERE status = 'shipped' AND amount > 100", "correct"),
                 ("SELECT id, amount FROM orders WHERE amount > 100", "missing_status"),
                 ("SELECT id, amount FROM orders WHERE status = 'shipped'", "missing_threshold"),
                 ("SELECT id, amount FROM orders WHERE status = 'pending' AND amount > 100", "wrong_literal"),
             ]),
            ("What is the average order amount for shipped orders?",
             "SELECT AVG(amount) FROM orders WHERE status = 'shipped'",
             [
                 ("SELECT AVG(amount) FROM orders WHERE status = 'shipped'", "correct"),
                 ("SELECT SUM(amount) FROM orders WHERE status = 'shipped'", "agg_mismatch"),
                 ("SELECT AVG(amount) FROM orders", "missing_status"),
             ]),
            ("Which customers have placed more than 2 orders?",
             "SELECT c.name, COUNT(o.id) FROM customers c JOIN orders o ON c.id = o.customer_id GROUP BY c.id, c.name HAVING COUNT(o.id) > 2",
             [
                 ("SELECT c.name, COUNT(*) FROM customers c JOIN orders o ON c.id = o.customer_id GROUP BY c.id HAVING COUNT(*) > 2", "correct"),
                 ("SELECT c.name, COUNT(o.id) FROM customers c JOIN orders o ON c.id = o.customer_id GROUP BY c.id, c.name", "missing_having"),
             ]),
            ("Show the cheapest product.",
             "SELECT name, price FROM products ORDER BY price ASC LIMIT 1",
             [
                 ("SELECT name, price FROM products ORDER BY price ASC LIMIT 1", "correct"),
                 ("SELECT name, price FROM products ORDER BY price DESC LIMIT 1", "order_direction"),
             ]),
        ],
    },
    "saas_billing": {
        "ddl": """
            CREATE TABLE accounts (id INTEGER PRIMARY KEY, company TEXT, country TEXT, plan TEXT);
            CREATE TABLE subscriptions (id INTEGER PRIMARY KEY, account_id INTEGER, started_at TEXT, mrr REAL, status TEXT);
            CREATE TABLE invoices (id INTEGER PRIMARY KEY, subscription_id INTEGER, billed_at TEXT, total REAL, paid INTEGER);

            INSERT INTO accounts VALUES
            (1,'Acme','United States','enterprise'),(2,'BharatTech','India','pro'),
            (3,'KochiCloud','India','enterprise'),(4,'MapleOps','Canada','starter'),
            (5,'EuroData','Germany','pro');

            INSERT INTO subscriptions VALUES
            (10,1,'2024-01-01',1200.0,'active'),(11,2,'2025-02-01',400.0,'active'),
            (12,3,'2025-04-15',900.0,'cancelled'),(13,4,'2025-01-20',100.0,'active'),
            (14,2,'2025-05-01',250.0,'active');

            INSERT INTO invoices VALUES
            (100,10,'2025-01-01',1200.0,1),(101,10,'2025-02-01',1200.0,1),
            (102,11,'2025-02-01',400.0,1),(103,12,'2025-04-15',900.0,0),
            (104,13,'2025-01-20',100.0,1),(105,14,'2025-05-01',250.0,1);
        """,
        "cases": [
            ("How many distinct accounts from India started a subscription in 2025?",
             "SELECT COUNT(DISTINCT a.id) FROM accounts a JOIN subscriptions s ON a.id = s.account_id WHERE a.country = 'India' AND s.started_at LIKE '2025%'",
             [
                 ("SELECT COUNT(DISTINCT a.id) FROM accounts a JOIN subscriptions s ON a.id = s.account_id WHERE a.country = 'India' AND s.started_at >= '2025-01-01' AND s.started_at < '2026-01-01'", "correct"),
                 ("SELECT COUNT(DISTINCT a.id) FROM accounts a JOIN subscriptions s ON a.id = s.account_id WHERE a.country = 'India' AND s.started_at LIKE '2025%'", "correct"),
                 ("SELECT COUNT(*) FROM accounts a JOIN subscriptions s ON a.id = s.account_id WHERE a.country = 'India'", "join_fanout_missing_time"),
                 ("SELECT COUNT(DISTINCT a.id) FROM accounts a JOIN subscriptions s ON a.id = s.account_id WHERE s.started_at >= '2025-01-01' AND s.started_at < '2026-01-01'", "missing_location"),
             ]),
            ("Show total MRR by account plan.",
             "SELECT a.plan, SUM(s.mrr) FROM accounts a JOIN subscriptions s ON a.id = s.account_id GROUP BY a.plan",
             [
                 ("SELECT a.plan, SUM(s.mrr) FROM accounts a JOIN subscriptions s ON a.id = s.account_id GROUP BY a.plan", "correct"),
                 ("SELECT a.plan, SUM(s.mrr) FROM accounts a JOIN subscriptions s ON a.id = s.account_id", "unaggregated_select"),
             ]),
            ("Show the top 2 highest MRR subscriptions.",
             "SELECT id, mrr FROM subscriptions ORDER BY mrr DESC LIMIT 2",
             [
                 ("SELECT id, mrr FROM subscriptions ORDER BY mrr DESC LIMIT 2", "correct"),
                 ("SELECT id, mrr FROM subscriptions ORDER BY mrr DESC", "missing_limit"),
                 ("SELECT id, mrr FROM subscriptions ORDER BY mrr ASC LIMIT 2", "order_direction"),
             ]),
            ("What is the average invoice total in 2025?",
             "SELECT AVG(total) FROM invoices WHERE billed_at LIKE '2025%'",
             [
                 ("SELECT AVG(total) FROM invoices WHERE billed_at >= '2025-01-01' AND billed_at < '2026-01-01'", "correct"),
                 ("SELECT SUM(total) FROM invoices WHERE billed_at LIKE '2025%'", "agg_mismatch"),
                 ("SELECT AVG(total) FROM invoices", "missing_time"),
             ]),
            ("List distinct companies with paid invoices over 300.",
             "SELECT DISTINCT a.company FROM accounts a JOIN subscriptions s ON a.id = s.account_id JOIN invoices i ON s.id = i.subscription_id WHERE i.paid = 1 AND i.total > 300",
             [
                 ("SELECT DISTINCT a.company FROM accounts a JOIN subscriptions s ON a.id = s.account_id JOIN invoices i ON s.id = i.subscription_id WHERE i.paid = 1 AND i.total > 300", "correct"),
                 ("SELECT a.company FROM accounts a JOIN subscriptions s ON a.id = s.account_id JOIN invoices i ON s.id = i.subscription_id WHERE i.paid = 1 AND i.total > 300", "missing_distinct"),
                 ("SELECT DISTINCT a.company FROM accounts a JOIN subscriptions s ON a.id = s.account_id JOIN invoices i ON s.id = i.subscription_id WHERE i.paid = 1", "missing_threshold"),
             ]),
            ("Show cancelled subscriptions.",
             "SELECT id, account_id, mrr FROM subscriptions WHERE status = 'cancelled'",
             [
                 ("SELECT id, account_id, mrr FROM subscriptions WHERE status = 'cancelled'", "correct"),
                 ("SELECT id, account_id, mrr FROM subscriptions", "missing_status"),
             ]),
        ],
    },
    "healthcare": {
        "ddl": """
            CREATE TABLE patients (id INTEGER PRIMARY KEY, name TEXT, city TEXT, birth_year INTEGER);
            CREATE TABLE doctors (id INTEGER PRIMARY KEY, name TEXT, specialty TEXT);
            CREATE TABLE appointments (id INTEGER PRIMARY KEY, patient_id INTEGER, doctor_id INTEGER, visit_date TEXT, fee REAL, status TEXT);

            INSERT INTO patients VALUES
            (1,'Ananya','Mumbai',1990),(2,'Kabir','Delhi',1985),(3,'Sara','London',1992),(4,'Ben','Toronto',1978);
            INSERT INTO doctors VALUES
            (1,'Dr. Rao','Cardiology'),(2,'Dr. Kim','Pediatrics'),(3,'Dr. Patel','Dermatology');
            INSERT INTO appointments VALUES
            (1,1,1,'2025-01-10',150.0,'completed'),(2,1,2,'2025-02-15',90.0,'completed'),
            (3,2,1,'2025-03-01',150.0,'cancelled'),(4,3,3,'2024-12-10',120.0,'completed'),
            (5,4,1,'2025-04-20',200.0,'completed');
        """,
        "cases": [
            ("How many distinct patients had an appointment in 2025?",
             "SELECT COUNT(DISTINCT patient_id) FROM appointments WHERE visit_date LIKE '2025%'",
             [
                 ("SELECT COUNT(DISTINCT patient_id) FROM appointments WHERE visit_date >= '2025-01-01' AND visit_date < '2026-01-01'", "correct"),
                 ("SELECT COUNT(*) FROM patients p JOIN appointments a ON p.id = a.patient_id", "join_fanout_missing_time"),
                 ("SELECT COUNT(DISTINCT patient_id) FROM appointments WHERE visit_date LIKE '2024%'", "year_mismatch"),
             ]),
            ("Show total appointment fees by doctor specialty.",
             "SELECT d.specialty, SUM(a.fee) FROM doctors d JOIN appointments a ON d.id = a.doctor_id GROUP BY d.specialty",
             [
                 ("SELECT d.specialty, SUM(a.fee) FROM doctors d JOIN appointments a ON d.id = a.doctor_id GROUP BY d.specialty", "correct"),
                 ("SELECT d.specialty, SUM(a.fee) FROM doctors d JOIN appointments a ON d.id = a.doctor_id", "unaggregated_select"),
                 ("SELECT d.specialty, fee FROM doctors d JOIN appointments a ON d.id = a.doctor_id", "missing_group_by"),
             ]),
            ("What is the average fee for completed appointments?",
             "SELECT AVG(fee) FROM appointments WHERE status = 'completed'",
             [
                 ("SELECT AVG(fee) FROM appointments WHERE status = 'completed'", "correct"),
                 ("SELECT SUM(fee) FROM appointments WHERE status = 'completed'", "agg_mismatch"),
                 ("SELECT AVG(fee) FROM appointments", "missing_status"),
             ]),
            ("Show the top 2 highest fee appointments.",
             "SELECT id, fee FROM appointments ORDER BY fee DESC LIMIT 2",
             [
                 ("SELECT id, fee FROM appointments ORDER BY fee DESC LIMIT 2", "correct"),
                 ("SELECT id, fee FROM appointments ORDER BY fee DESC", "missing_limit"),
                 ("SELECT id, fee FROM appointments ORDER BY fee ASC LIMIT 2", "order_direction"),
             ]),
            ("List appointments with fee more than 100 in 2025.",
             "SELECT id, visit_date, fee FROM appointments WHERE fee > 100 AND visit_date LIKE '2025%'",
             [
                 ("SELECT id, visit_date, fee FROM appointments WHERE fee > 100 AND visit_date LIKE '2025%'", "correct"),
                 ("SELECT id, visit_date, fee FROM appointments WHERE visit_date LIKE '2025%'", "missing_threshold"),
                 ("SELECT id, visit_date, fee FROM appointments WHERE fee > 100", "missing_time"),
             ]),
        ],
    },
    "hr_payroll": {
        "ddl": """
            CREATE TABLE departments (id INTEGER PRIMARY KEY, name TEXT, location TEXT);
            CREATE TABLE employees (id INTEGER PRIMARY KEY, name TEXT, dept_id INTEGER, country TEXT, hire_date TEXT, salary REAL);
            CREATE TABLE bonuses (id INTEGER PRIMARY KEY, employee_id INTEGER, paid_date TEXT, amount REAL);

            INSERT INTO departments VALUES (1,'Engineering','India'),(2,'Sales','United States'),(3,'Design','Germany');
            INSERT INTO employees VALUES
            (1,'Priya',1,'India','2022-03-01',110000),(2,'Vikram',1,'India','2025-01-15',95000),
            (3,'Sam',2,'United States','2023-07-10',120000),(4,'Lena',3,'Germany','2025-02-20',88000);
            INSERT INTO bonuses VALUES
            (1,1,'2025-01-10',5000),(2,1,'2025-06-10',7000),(3,2,'2025-03-15',4000),(4,3,'2024-12-20',6000);
        """,
        "cases": [
            ("How many distinct employees from India received a bonus in 2025?",
             "SELECT COUNT(DISTINCT e.id) FROM employees e JOIN bonuses b ON e.id = b.employee_id WHERE e.country = 'India' AND b.paid_date LIKE '2025%'",
             [
                 ("SELECT COUNT(DISTINCT e.id) FROM employees e JOIN bonuses b ON e.id = b.employee_id WHERE e.country = 'India' AND b.paid_date >= '2025-01-01' AND b.paid_date < '2026-01-01'", "correct"),
                 ("SELECT COUNT(DISTINCT e.id) FROM employees e JOIN bonuses b ON e.id = b.employee_id WHERE e.country = 'India' AND b.paid_date LIKE '2025%'", "correct"),
                 ("SELECT COUNT(*) FROM employees e JOIN bonuses b ON e.id = b.employee_id WHERE e.country = 'India'", "join_fanout_missing_time"),
                 ("SELECT COUNT(DISTINCT e.id) FROM employees e JOIN bonuses b ON e.id = b.employee_id WHERE b.paid_date >= '2025-01-01' AND b.paid_date < '2026-01-01'", "missing_location"),
             ]),
            ("Show average salary per department.",
             "SELECT d.name, AVG(e.salary) FROM departments d JOIN employees e ON d.id = e.dept_id GROUP BY d.name",
             [
                 ("SELECT d.name, AVG(e.salary) FROM departments d JOIN employees e ON d.id = e.dept_id GROUP BY d.name", "correct"),
                 ("SELECT d.name, AVG(e.salary) FROM departments d JOIN employees e ON d.id = e.dept_id", "unaggregated_select"),
                 ("SELECT d.name, SUM(e.salary) FROM departments d JOIN employees e ON d.id = e.dept_id GROUP BY d.name", "agg_mismatch"),
             ]),
            ("Show the top 2 highest paid employees.",
             "SELECT name, salary FROM employees ORDER BY salary DESC LIMIT 2",
             [
                 ("SELECT name, salary FROM employees ORDER BY salary DESC LIMIT 2", "correct"),
                 ("SELECT name, salary FROM employees ORDER BY salary DESC", "missing_limit"),
                 ("SELECT name, salary FROM employees ORDER BY salary ASC LIMIT 2", "order_direction"),
             ]),
            ("Which employees received bonuses totaling more than 8000?",
             "SELECT e.name, SUM(b.amount) FROM employees e JOIN bonuses b ON e.id = b.employee_id GROUP BY e.id, e.name HAVING SUM(b.amount) > 8000",
             [
                 ("SELECT e.name, SUM(b.amount) FROM employees e JOIN bonuses b ON e.id = b.employee_id GROUP BY e.id, e.name HAVING SUM(b.amount) > 8000", "correct"),
                 ("SELECT e.name, SUM(b.amount) FROM employees e JOIN bonuses b ON e.id = b.employee_id GROUP BY e.id, e.name", "missing_having"),
             ]),
            ("Find employees hired in 2025.",
             "SELECT name, hire_date FROM employees WHERE hire_date LIKE '2025%'",
             [
                 ("SELECT name, hire_date FROM employees WHERE hire_date >= '2025-01-01' AND hire_date < '2026-01-01'", "correct"),
                 ("SELECT name, hire_date FROM employees", "missing_time"),
                 ("SELECT name, unknown_col FROM employees WHERE hire_date LIKE '2025%'", "runtime_error"),
             ]),
        ],
    },
    "university": {
        "ddl": """
            CREATE TABLE students (id INTEGER PRIMARY KEY, name TEXT, country TEXT, major TEXT);
            CREATE TABLE courses (id INTEGER PRIMARY KEY, title TEXT, department TEXT, credits INTEGER);
            CREATE TABLE enrollments (id INTEGER PRIMARY KEY, student_id INTEGER, course_id INTEGER, enrolled_year INTEGER, grade REAL);

            INSERT INTO students VALUES
            (1,'Aarav','India','CS'),(2,'Diya','India','Math'),(3,'Chloe','France','CS'),(4,'Ethan','United States','Physics');
            INSERT INTO courses VALUES
            (10,'Databases','CS',4),(11,'Algorithms','CS',4),(12,'Calculus','Math',3),(13,'Optics','Physics',3);
            INSERT INTO enrollments VALUES
            (1,1,10,2025,92.0),(2,1,11,2025,88.0),(3,2,12,2025,95.0),(4,3,10,2024,84.0),(5,4,13,2025,79.0);
        """,
        "cases": [
            ("How many distinct students from India enrolled in 2025?",
             "SELECT COUNT(DISTINCT s.id) FROM students s JOIN enrollments e ON s.id = e.student_id WHERE s.country = 'India' AND e.enrolled_year = 2025",
             [
                 ("SELECT COUNT(DISTINCT s.id) FROM students s JOIN enrollments e ON s.id = e.student_id WHERE s.country = 'India' AND e.enrolled_year = 2025", "correct"),
                 ("SELECT COUNT(*) FROM students s JOIN enrollments e ON s.id = e.student_id WHERE s.country = 'India'", "join_fanout_missing_time"),
                 ("SELECT COUNT(DISTINCT s.id) FROM students s JOIN enrollments e ON s.id = e.student_id WHERE e.enrolled_year = 2025", "missing_location"),
             ]),
            ("What is the average grade per course?",
             "SELECT c.title, AVG(e.grade) FROM courses c JOIN enrollments e ON c.id = e.course_id GROUP BY c.title",
             [
                 ("SELECT c.title, AVG(e.grade) FROM courses c JOIN enrollments e ON c.id = e.course_id GROUP BY c.title", "correct"),
                 ("SELECT c.title, AVG(e.grade) FROM courses c JOIN enrollments e ON c.id = e.course_id", "unaggregated_select"),
                 ("SELECT c.title, COUNT(e.grade) FROM courses c JOIN enrollments e ON c.id = e.course_id GROUP BY c.title", "agg_mismatch"),
             ]),
            ("Show the top 2 students by highest grade.",
             "SELECT s.name, e.grade FROM students s JOIN enrollments e ON s.id = e.student_id ORDER BY e.grade DESC LIMIT 2",
             [
                 ("SELECT s.name, e.grade FROM students s JOIN enrollments e ON s.id = e.student_id ORDER BY e.grade DESC LIMIT 2", "correct"),
                 ("SELECT s.name, e.grade FROM students s JOIN enrollments e ON s.id = e.student_id ORDER BY e.grade DESC", "missing_limit"),
                 ("SELECT s.name, e.grade FROM students s JOIN enrollments e ON s.id = e.student_id ORDER BY e.grade ASC LIMIT 2", "order_direction"),
             ]),
            ("Show the lowest grade recorded.",
             "SELECT MIN(grade) FROM enrollments",
             [
                 ("SELECT MIN(grade) FROM enrollments", "correct"),
                 ("SELECT grade FROM enrollments ORDER BY grade DESC LIMIT 1", "order_direction"),
             ]),
        ],
    },
    "logistics": {
        "ddl": """
            CREATE TABLE warehouses (id INTEGER PRIMARY KEY, city TEXT, country TEXT);
            CREATE TABLE shipments (id INTEGER PRIMARY KEY, warehouse_id INTEGER, ship_date TEXT, weight_kg REAL, status TEXT);

            INSERT INTO warehouses VALUES (1,'Bengaluru','India'),(2,'Berlin','Germany'),(3,'Austin','United States');
            INSERT INTO shipments VALUES
            (1,1,'2025-01-05',12.5,'shipped'),(2,1,'2025-02-11',40.0,'shipped'),
            (3,2,'2025-03-19',8.0,'pending'),(4,3,'2024-11-02',22.0,'shipped'),
            (5,1,'2025-05-01',15.0,'cancelled');
        """,
        "cases": [
            ("How many shipped shipments came from warehouses in India in 2025?",
             "SELECT COUNT(*) FROM shipments s JOIN warehouses w ON s.warehouse_id = w.id WHERE w.country = 'India' AND s.status = 'shipped' AND s.ship_date LIKE '2025%'",
             [
                 ("SELECT COUNT(s.id) FROM shipments s JOIN warehouses w ON s.warehouse_id = w.id WHERE w.country = 'India' AND s.status = 'shipped' AND s.ship_date >= '2025-01-01' AND s.ship_date < '2026-01-01'", "correct"),
                 ("SELECT COUNT(*) FROM shipments s JOIN warehouses w ON s.warehouse_id = w.id WHERE w.country = 'India' AND s.ship_date LIKE '2025%'", "missing_status"),
                 ("SELECT COUNT(*) FROM shipments s JOIN warehouses w ON s.warehouse_id = w.id WHERE s.status = 'shipped' AND s.ship_date LIKE '2025%'", "missing_location"),
                 ("SELECT COUNT(*) FROM shipments s JOIN warehouses w ON s.warehouse_id = w.id WHERE w.country = 'India' AND s.status = 'shipped'", "missing_time"),
             ]),
            ("Show total shipment weight by warehouse country.",
             "SELECT w.country, SUM(s.weight_kg) FROM warehouses w JOIN shipments s ON w.id = s.warehouse_id GROUP BY w.country",
             [
                 ("SELECT w.country, SUM(s.weight_kg) FROM warehouses w JOIN shipments s ON w.id = s.warehouse_id GROUP BY w.country", "correct"),
                 ("SELECT w.country, SUM(s.weight_kg) FROM warehouses w JOIN shipments s ON w.id = s.warehouse_id", "unaggregated_select"),
             ]),
            ("Show the top 2 heaviest shipments.",
             "SELECT id, weight_kg FROM shipments ORDER BY weight_kg DESC LIMIT 2",
             [
                 ("SELECT id, weight_kg FROM shipments ORDER BY weight_kg DESC LIMIT 2", "correct"),
                 ("SELECT id, weight_kg FROM shipments ORDER BY weight_kg DESC", "missing_limit"),
                 ("SELECT id, weight_kg FROM shipments ORDER BY weight_kg ASC LIMIT 2", "order_direction"),
             ]),
            ("What is the average weight of shipped shipments?",
             "SELECT AVG(weight_kg) FROM shipments WHERE status = 'shipped'",
             [
                 ("SELECT AVG(weight_kg) FROM shipments WHERE status = 'shipped'", "correct"),
                 ("SELECT SUM(weight_kg) FROM shipments WHERE status = 'shipped'", "agg_mismatch"),
                 ("SELECT AVG(weight_kg) FROM shipments", "missing_status"),
             ]),
        ],
    },
    "banking": {
        "ddl": """
            CREATE TABLE branches (id INTEGER PRIMARY KEY, name TEXT, country TEXT);
            CREATE TABLE bank_accounts (id INTEGER PRIMARY KEY, owner TEXT, branch_id INTEGER, balance REAL);
            CREATE TABLE transactions (id INTEGER PRIMARY KEY, account_id INTEGER, txn_date TEXT, amount REAL, status TEXT);

            INSERT INTO branches VALUES (1,'Mumbai Main','India'),(2,'London City','United Kingdom');
            INSERT INTO bank_accounts VALUES (1,'Meera',1,5000.0),(2,'Rohan',1,1200.0),(3,'Oliver',2,9000.0);
            INSERT INTO transactions VALUES
            (1,1,'2025-01-03',450.0,'completed'),(2,1,'2025-02-04',1500.0,'completed'),
            (3,2,'2025-03-10',200.0,'failed'),(4,3,'2024-10-12',800.0,'completed');
        """,
        "cases": [
            ("How many distinct accounts in India had completed transactions in 2025?",
             "SELECT COUNT(DISTINCT a.id) FROM bank_accounts a JOIN branches b ON a.branch_id = b.id JOIN transactions t ON a.id = t.account_id WHERE b.country = 'India' AND t.status = 'completed' AND t.txn_date LIKE '2025%'",
             [
                 ("SELECT COUNT(DISTINCT a.id) FROM bank_accounts a JOIN branches b ON a.branch_id = b.id JOIN transactions t ON a.id = t.account_id WHERE b.country = 'India' AND t.status = 'completed' AND t.txn_date >= '2025-01-01' AND t.txn_date < '2026-01-01'", "correct"),
                 ("SELECT COUNT(*) FROM bank_accounts a JOIN branches b ON a.branch_id = b.id JOIN transactions t ON a.id = t.account_id WHERE b.country = 'India' AND t.status = 'completed'", "join_fanout_missing_time"),
                 ("SELECT COUNT(DISTINCT a.id) FROM bank_accounts a JOIN branches b ON a.branch_id = b.id JOIN transactions t ON a.id = t.account_id WHERE t.status = 'completed' AND t.txn_date LIKE '2025%'", "missing_location"),
             ]),
            ("Show total balance per branch country.",
             "SELECT b.country, SUM(a.balance) FROM branches b JOIN bank_accounts a ON b.id = a.branch_id GROUP BY b.country",
             [
                 ("SELECT b.country, SUM(a.balance) FROM branches b JOIN bank_accounts a ON b.id = a.branch_id GROUP BY b.country", "correct"),
                 ("SELECT b.country, SUM(a.balance) FROM branches b JOIN bank_accounts a ON b.id = a.branch_id", "unaggregated_select"),
             ]),
            ("List completed transactions over 500.",
             "SELECT id, amount FROM transactions WHERE status = 'completed' AND amount > 500",
             [
                 ("SELECT id, amount FROM transactions WHERE status = 'completed' AND amount > 500", "correct"),
                 ("SELECT id, amount FROM transactions WHERE status = 'completed'", "missing_threshold"),
                 ("SELECT id, amount FROM transactions WHERE amount > 500", "missing_status"),
             ]),
            ("Show the top 2 accounts by balance.",
             "SELECT owner, balance FROM bank_accounts ORDER BY balance DESC LIMIT 2",
             [
                 ("SELECT owner, balance FROM bank_accounts ORDER BY balance DESC LIMIT 2", "correct"),
                 ("SELECT owner, balance FROM bank_accounts ORDER BY balance DESC", "missing_limit"),
                 ("SELECT owner, balance FROM bank_accounts ORDER BY balance ASC LIMIT 2", "order_direction"),
             ]),
        ],
    },
    "library": {
        "ddl": """
            CREATE TABLE members (id INTEGER PRIMARY KEY, name TEXT, city TEXT, joined_year INTEGER);
            CREATE TABLE books (id INTEGER PRIMARY KEY, title TEXT, genre TEXT, pages INTEGER);
            CREATE TABLE loans (id INTEGER PRIMARY KEY, member_id INTEGER, book_id INTEGER, loan_date TEXT, returned INTEGER);

            INSERT INTO members VALUES (1,'Tara','Pune',2023),(2,'Kiran','Chennai',2024),(3,'Lucas','Berlin',2025);
            INSERT INTO books VALUES (1,'SQL Internals','Tech',420),(2,'Linear Algebra','Math',380),(3,'Short Stories','Fiction',190);
            INSERT INTO loans VALUES (1,1,1,'2025-01-12',1),(2,1,2,'2025-02-20',0),(3,2,3,'2024-12-01',1),(4,3,1,'2025-03-05',1);
        """,
        "cases": [
            ("How many distinct members borrowed a book in 2025?",
             "SELECT COUNT(DISTINCT member_id) FROM loans WHERE loan_date LIKE '2025%'",
             [
                 ("SELECT COUNT(DISTINCT member_id) FROM loans WHERE loan_date >= '2025-01-01' AND loan_date < '2026-01-01'", "correct"),
                 ("SELECT COUNT(*) FROM members m JOIN loans l ON m.id = l.member_id", "join_fanout_missing_time"),
                 ("SELECT COUNT(DISTINCT member_id) FROM loans WHERE loan_date LIKE '2024%'", "year_mismatch"),
             ]),
            ("Show the average page count by genre.",
             "SELECT genre, AVG(pages) FROM books GROUP BY genre",
             [
                 ("SELECT genre, AVG(pages) FROM books GROUP BY genre", "correct"),
                 ("SELECT genre, AVG(pages) FROM books", "unaggregated_select"),
                 ("SELECT genre, SUM(pages) FROM books GROUP BY genre", "agg_mismatch"),
             ]),
            ("Show the top 2 longest books by pages.",
             "SELECT title, pages FROM books ORDER BY pages DESC LIMIT 2",
             [
                 ("SELECT title, pages FROM books ORDER BY pages DESC LIMIT 2", "correct"),
                 ("SELECT title, pages FROM books ORDER BY pages DESC", "missing_limit"),
                 ("SELECT title, pages FROM books ORDER BY pages ASC LIMIT 2", "order_direction"),
             ]),
            ("List books with more than 300 pages.",
             "SELECT title, pages FROM books WHERE pages > 300",
             [
                 ("SELECT title, pages FROM books WHERE pages > 300", "correct"),
                 ("SELECT title, pages FROM books", "missing_threshold"),
             ]),
        ],
    },
    "flights": {
        "ddl": """
            CREATE TABLE airports (code TEXT PRIMARY KEY, city TEXT, country TEXT);
            CREATE TABLE bookings (id INTEGER PRIMARY KEY, passenger TEXT, origin_code TEXT, flight_date TEXT, fare REAL, status TEXT);

            INSERT INTO airports VALUES ('DEL','Delhi','India'),('BOM','Mumbai','India'),('LHR','London','United Kingdom'),('JFK','New York','United States');
            INSERT INTO bookings VALUES
            (1,'Nikhil','DEL','2025-01-20',320.0,'confirmed'),
            (2,'Nikhil','BOM','2025-03-14',280.0,'confirmed'),
            (3,'Emma','LHR','2025-04-02',610.0,'cancelled'),
            (4,'Alex','JFK','2024-11-18',490.0,'confirmed');
        """,
        "cases": [
            ("How many bookings departed from India in 2025?",
             "SELECT COUNT(*) FROM bookings b JOIN airports a ON b.origin_code = a.code WHERE a.country = 'India' AND b.flight_date LIKE '2025%'",
             [
                 ("SELECT COUNT(*) FROM bookings b JOIN airports a ON b.origin_code = a.code WHERE a.country = 'India' AND b.flight_date >= '2025-01-01' AND b.flight_date < '2026-01-01'", "correct"),
                 ("SELECT COUNT(*) FROM bookings b JOIN airports a ON b.origin_code = a.code WHERE b.flight_date LIKE '2025%'", "missing_location"),
                 ("SELECT COUNT(*) FROM bookings b JOIN airports a ON b.origin_code = a.code WHERE a.country = 'India'", "missing_time"),
             ]),
            ("What is the average fare per country?",
             "SELECT a.country, AVG(b.fare) FROM airports a JOIN bookings b ON a.code = b.origin_code GROUP BY a.country",
             [
                 ("SELECT a.country, AVG(b.fare) FROM airports a JOIN bookings b ON a.code = b.origin_code GROUP BY a.country", "correct"),
                 ("SELECT a.country, AVG(b.fare) FROM airports a JOIN bookings b ON a.code = b.origin_code", "unaggregated_select"),
                 ("SELECT a.country, SUM(b.fare) FROM airports a JOIN bookings b ON a.code = b.origin_code GROUP BY a.country", "agg_mismatch"),
             ]),
            ("Show the top 2 most expensive bookings.",
             "SELECT id, passenger, fare FROM bookings ORDER BY fare DESC LIMIT 2",
             [
                 ("SELECT id, passenger, fare FROM bookings ORDER BY fare DESC LIMIT 2", "correct"),
                 ("SELECT id, passenger, fare FROM bookings ORDER BY fare DESC", "missing_limit"),
                 ("SELECT id, passenger, fare FROM bookings ORDER BY fare ASC LIMIT 2", "order_direction"),
             ]),
            ("Show cancelled bookings.",
             "SELECT id, passenger, fare FROM bookings WHERE status = 'cancelled'",
             [
                 ("SELECT id, passenger, fare FROM bookings WHERE status = 'cancelled'", "correct"),
                 ("SELECT id, passenger, fare FROM bookings", "missing_status"),
             ]),
        ],
    },
    "crm_support": {
        "ddl": """
            CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, country TEXT, tier TEXT);
            CREATE TABLE tickets (id INTEGER PRIMARY KEY, user_id INTEGER, opened_at TEXT, priority TEXT, status TEXT);

            INSERT INTO users VALUES (1,'Dev','India','enterprise'),(2,'Sonia','India','pro'),(3,'Mark','United States','free');
            INSERT INTO tickets VALUES
            (1,1,'2025-01-09','high','closed'),(2,1,'2025-02-19','medium','open'),
            (3,2,'2025-03-25','high','open'),(4,3,'2024-10-05','low','closed');
        """,
        "cases": [
            ("How many distinct users from India opened a ticket in 2025?",
             "SELECT COUNT(DISTINCT u.id) FROM users u JOIN tickets t ON u.id = t.user_id WHERE u.country = 'India' AND t.opened_at LIKE '2025%'",
             [
                 ("SELECT COUNT(DISTINCT u.id) FROM users u JOIN tickets t ON u.id = t.user_id WHERE u.country = 'India' AND t.opened_at >= '2025-01-01' AND t.opened_at < '2026-01-01'", "correct"),
                 ("SELECT COUNT(DISTINCT u.id) FROM users u JOIN tickets t ON u.id = t.user_id WHERE u.country = 'India' AND t.opened_at LIKE '2025%'", "correct"),
                 ("SELECT COUNT(*) FROM users u JOIN tickets t ON u.id = t.user_id WHERE u.country = 'India'", "join_fanout_missing_time"),
                 ("SELECT COUNT(DISTINCT u.id) FROM users u JOIN tickets t ON u.id = t.user_id WHERE t.opened_at >= '2025-01-01' AND t.opened_at < '2026-01-01'", "missing_location"),
             ]),
            ("Show ticket counts by user tier.",
             "SELECT u.tier, COUNT(t.id) FROM users u JOIN tickets t ON u.id = t.user_id GROUP BY u.tier",
             [
                 ("SELECT u.tier, COUNT(t.id) FROM users u JOIN tickets t ON u.id = t.user_id GROUP BY u.tier", "correct"),
                 ("SELECT u.tier, COUNT(t.id) FROM users u JOIN tickets t ON u.id = t.user_id", "unaggregated_select"),
             ]),
            ("Show the top 2 most recent tickets.",
             "SELECT id, opened_at, status FROM tickets ORDER BY opened_at DESC LIMIT 2",
             [
                 ("SELECT id, opened_at, status FROM tickets ORDER BY opened_at DESC LIMIT 2", "correct"),
                 ("SELECT id, opened_at, status FROM tickets ORDER BY opened_at DESC", "missing_limit"),
                 ("SELECT id, opened_at, status FROM tickets ORDER BY opened_at ASC LIMIT 2", "order_direction"),
             ]),
            ("What is the total number of tickets opened in 2025?",
             "SELECT COUNT(*) FROM tickets WHERE opened_at LIKE '2025%'",
             [
                 ("SELECT COUNT(id) FROM tickets WHERE opened_at >= '2025-01-01' AND opened_at < '2026-01-01'", "correct"),
                 ("SELECT COUNT(*) FROM tickets WHERE opened_at LIKE '2024%'", "year_mismatch"),
                 ("SELECT COUNT(*) FROM tickets", "missing_time"),
             ]),
        ],
    },
    "retail_pos": {
        "ddl": """
            CREATE TABLE stores (id INTEGER PRIMARY KEY, city TEXT, country TEXT);
            CREATE TABLE cashiers (id INTEGER PRIMARY KEY, name TEXT, store_id INTEGER);
            CREATE TABLE receipts (id INTEGER PRIMARY KEY, store_id INTEGER, cashier_id INTEGER, sale_date TEXT, total REAL, payment_method TEXT);

            INSERT INTO stores VALUES (1,'Mumbai','India'),(2,'Austin','United States'),(3,'Toronto','Canada');
            INSERT INTO cashiers VALUES (1,'Neha',1),(2,'Omar',2),(3,'Claire',3);
            INSERT INTO receipts VALUES
            (1,1,1,'2025-01-12',140.0,'card'),(2,1,1,'2025-03-04',85.0,'cash'),
            (3,2,2,'2025-04-09',210.0,'card'),(4,3,3,'2024-11-22',95.0,'card');
        """,
        "cases": [
            ("Rank stores by total 2025 sales.",
             "SELECT s.city, SUM(r.total) AS sales, RANK() OVER (ORDER BY SUM(r.total) DESC) AS rnk FROM stores s JOIN receipts r ON s.id = r.store_id WHERE r.sale_date LIKE '2025%' GROUP BY s.city",
             [
                 ("SELECT s.city, SUM(r.total) AS sales, RANK() OVER (ORDER BY SUM(r.total) DESC) AS rnk FROM stores s JOIN receipts r ON s.id = r.store_id WHERE r.sale_date >= '2025-01-01' AND r.sale_date < '2026-01-01' GROUP BY s.city", "correct"),
                 ("SELECT s.city, SUM(r.total) AS sales FROM stores s CROSS JOIN receipts r WHERE r.sale_date LIKE '2025%' GROUP BY s.city", "cartesian_join"),
                 ("SELECT id, r.total FROM stores s JOIN receipts r ON s.id = r.store_id", "ambiguous_column"),
             ]),
            ("How many receipts were paid in 2025 in India?",
             "SELECT COUNT(*) FROM receipts r JOIN stores s ON r.store_id = s.id WHERE s.country = 'India' AND r.sale_date LIKE '2025%'",
             [
                 ("SELECT COUNT(*) FROM receipts r JOIN stores s ON r.store_id = s.id WHERE s.country = 'India' AND r.sale_date >= '2025-01-01' AND r.sale_date < '2026-01-01'", "correct"),
                 ("SELECT COUNT(*) FROM receipts r JOIN stores s ON r.store_id = s.id WHERE r.sale_date LIKE '2025%'", "missing_location"),
                 ("SELECT COUNT(*) FROM receipts r JOIN stores s ON r.store_id = s.id WHERE s.country = 'India'", "missing_time"),
             ]),
            ("Show receipts with total over 100.",
             "SELECT id, total FROM receipts WHERE total > 100",
             [
                 ("WITH hi AS (SELECT id, total FROM receipts WHERE total > 100) SELECT id, total FROM hi", "correct"),
                 ("SELECT id, nonexistent_col FROM receipts WHERE total > 100", "unknown_column"),
                 ("SELECT id, total FROM receipts", "missing_threshold"),
             ]),
        ],
    },
    "telecom_usage": {
        "ddl": """
            CREATE TABLE subscribers (id INTEGER PRIMARY KEY, name TEXT, country TEXT, plan TEXT);
            CREATE TABLE call_records (id INTEGER PRIMARY KEY, sub_id INTEGER, call_date TEXT, minutes INTEGER, status TEXT);

            INSERT INTO subscribers VALUES (1,'Ritu','India','unlimited'),(2,'Karan','India','basic'),(3,'Zoe','Canada','unlimited');
            INSERT INTO call_records VALUES
            (1,1,'2025-01-05',35,'completed'),(2,1,'2025-02-10',50,'completed'),
            (3,2,'2025-03-11',12,'failed'),(4,3,'2024-12-19',25,'completed');
        """,
        "cases": [
            ("How many distinct subscribers from India had completed calls in 2025?",
             "SELECT COUNT(DISTINCT s.id) FROM subscribers s JOIN call_records c ON s.id = c.sub_id WHERE s.country = 'India' AND c.status = 'completed' AND c.call_date LIKE '2025%'",
             [
                 ("SELECT COUNT(DISTINCT s.id) FROM subscribers s JOIN call_records c ON s.id = c.sub_id WHERE s.country = 'India' AND c.status = 'completed' AND c.call_date >= '2025-01-01' AND c.call_date < '2026-01-01'", "correct"),
                 ("SELECT COUNT(*) FROM subscribers s JOIN call_records c ON s.id = c.sub_id WHERE s.country = 'India' AND c.status = 'completed'", "join_fanout_missing_time"),
                 ("SELECT COUNT(DISTINCT s.id) FROM subscribers s JOIN call_records c ON s.id = c.sub_id WHERE s.country = 'India' AND c.call_date LIKE '2025%'", "missing_status"),
             ]),
            ("Show average call minutes per subscriber plan.",
             "SELECT s.plan, AVG(c.minutes) FROM subscribers s JOIN call_records c ON s.id = c.sub_id GROUP BY s.plan",
             [
                 ("SELECT s.plan, AVG(c.minutes) FROM subscribers s JOIN call_records c ON s.id = c.sub_id GROUP BY s.plan", "correct"),
                 ("SELECT s.plan, AVG(c.minutes) FROM subscribers s JOIN call_records c ON s.id = c.sub_id", "unaggregated_select"),
                 ("SELECT s.plan, SUM(c.minutes) FROM subscribers s JOIN call_records c ON s.id = c.sub_id GROUP BY s.plan", "agg_mismatch"),
             ]),
            ("Show the top 2 longest completed calls.",
             "SELECT id, minutes FROM call_records WHERE status = 'completed' ORDER BY minutes DESC LIMIT 2",
             [
                 ("SELECT id, minutes FROM call_records WHERE status = 'completed' ORDER BY minutes DESC LIMIT 2", "correct"),
                 ("SELECT id, minutes FROM call_records WHERE status = 'completed' ORDER BY minutes DESC", "missing_limit"),
                 ("SELECT id, minutes FROM call_records WHERE status = 'completed' ORDER BY minutes ASC LIMIT 2", "order_direction"),
             ]),
        ],
    },
}


def build_benchmark(db_dir: Path, pairs_out: Path) -> tuple[int, int]:
    db_dir.mkdir(parents=True, exist_ok=True)
    pairs_out.parent.mkdir(parents=True, exist_ok=True)
    total_pairs = 0
    for db_id, spec in SCHEMAS_AND_CASES.items():
        db_path = db_dir / f"{db_id}.sqlite3"
        if db_path.exists():
            db_path.unlink()
        conn = sqlite3.connect(db_path)
        try:
            conn.executescript(spec["ddl"])
            conn.commit()
        finally:
            conn.close()

    with pairs_out.open("w", encoding="utf-8") as fh:
        for db_id, spec in SCHEMAS_AND_CASES.items():
            db_path = (db_dir / f"{db_id}.sqlite3").as_posix()
            for question, reference_sql, candidates in spec["cases"]:
                for generated_sql, category in candidates:
                    record = {
                        "database": db_path,
                        "database_id": db_id,
                        "question": question,
                        "generated_sql": generated_sql,
                        "reference_sql": reference_sql,
                        "category": category,
                    }
                    fh.write(json.dumps(record) + "\n")
                    total_pairs += 1
    return len(SCHEMAS_AND_CASES), total_pairs


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--db-dir", default="data/benchmark_dbs")
    parser.add_argument("--out", default="data/benchmark_pairs.jsonl")
    args = parser.parse_args()
    dbs, pairs = build_benchmark(Path(args.db_dir), Path(args.out))
    print(f"Built {dbs} databases and {pairs} labeled pairs at {args.out}")


if __name__ == "__main__":
    main()
