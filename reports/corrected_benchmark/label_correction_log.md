# Benchmark Label Correction Log

Independent verification of the 11 queries in `data/benchmark_pairs.jsonl` / `data/benchmark_features.jsonl`
where `category != 'correct'` yet execution-equivalence labeling (`scripts/label_dataset.py`) produced `wrong=False`.

Only verified mislabeled rows (`11 / 161`) are flipped from `False` to `True`; all other `150` rows retain their original labels.

| Row # | Database | Category | Original Label | Corrected Label | Primary Semantic Error |
| ---: | --- | --- | --- | --- | --- |
| 18 | `ecommerce` | `missing_status` | `wrong=False` | `wrong=True` | Omitted required status predicate (`status = 'shipped'`). |
| 39 | `saas_billing` | `missing_time` | `wrong=False` | `wrong=True` | Omitted required year filter (`billed_at LIKE '2025%'` / 2025 date range). |
| 63 | `hr_payroll` | `missing_location` | `wrong=False` | `wrong=True` | Omitted required location filter (`e.country = 'India'`). |
| 88 | `logistics` | `missing_location` | `wrong=False` | `wrong=True` | Omitted required warehouse country filter (`w.country = 'India'`). |
| 89 | `logistics` | `missing_time` | `wrong=False` | `wrong=True` | Omitted required year filter (`s.ship_date LIKE '2025%'`). |
| 100 | `banking` | `missing_location` | `wrong=False` | `wrong=True` | Omitted required branch country filter (`b.country = 'India'`). |
| 105 | `banking` | `missing_status` | `wrong=False` | `wrong=True` | Omitted required status filter (`status = 'completed'`). |
| 114 | `library` | `agg_mismatch` | `wrong=False` | `wrong=True` | Used wrong aggregate `SUM(pages)` instead of `AVG(pages)`. |
| 122 | `flights` | `missing_time` | `wrong=False` | `wrong=True` | Omitted required flight year filter (`b.flight_date LIKE '2025%'`). |
| 134 | `crm_support` | `missing_location` | `wrong=False` | `wrong=True` | Omitted required user country filter (`u.country = 'India'`). |
| 148 | `retail_pos` | `missing_time` | `wrong=False` | `wrong=True` | Omitted required sale year filter (`r.sale_date LIKE '2025%'`). |

---

## Case #18 — `ecommerce` (`missing_status`)
- **Dataset ID:** `ecommerce` (row `18`, 0-indexed)
- **Database file:** `data/benchmark_dbs/ecommerce.sqlite3`
- **Natural-language question:** List all shipped orders with amount over 100.
- **Expected SQL:** `SELECT id, amount FROM orders WHERE status = 'shipped' AND amount > 100`
- **Candidate SQL:** `SELECT id, amount FROM orders WHERE amount > 100`
- **Original label:** `wrong=False`
- **Corrected label:** `wrong=True`
- **Exact semantic error:** Omitted required status predicate (`status = 'shipped'`).
- **Why execution equality failed:** In `orders`, every row with `amount > 100` (`id` 102, 105, 106) happens to have `status = 'shipped'`; all `pending` and `cancelled` orders have `amount <= 90`. (Observed results: expected=`[(102, 120.0), (105, 210.0), (106, 300.0)]`, candidate=`[(102, 120.0), (105, 210.0), (106, 300.0)]`)
- **Evidence supporting correction:** Schema column `orders.status` holds `'shipped'`, `'pending'`, `'cancelled'`. Removing `status = 'shipped'` alters query meaning for any order > 100 that is pending/cancelled; equality holds only as an artifact of the 8-row fixture.
- **Schema:**
```sql
CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT, email TEXT, country TEXT, signup_date TEXT)
CREATE TABLE order_items (id INTEGER PRIMARY KEY, order_id INTEGER, product_id INTEGER, quantity INTEGER, unit_price REAL)
CREATE TABLE orders (id INTEGER PRIMARY KEY, customer_id INTEGER, order_date TEXT, amount REAL, status TEXT)
CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, category TEXT, price REAL)
```
- **Fixture rows:**
  - `customers` (`id, name, email, country, signup_date`): `[(1, 'Asha', 'asha@test', 'India', '2023-05-01'), (2, 'Ravi', 'ravi@test', 'India', '2024-02-10'), (3, 'Isha', 'isha@test', 'India', '2025-01-12'), (4, 'Noah', 'noah@test', 'United States', '2023-08-19'), (5, 'Maya', 'maya@test', 'Singapore', '2024-06-05'), (6, 'Liam', 'liam@test', 'Canada', '2025-02-01')]`
  - `order_items` (`id, order_id, product_id, quantity, unit_price`): `[(1, 102, 1, 1, 999.0), (2, 102, 2, 2, 25.0), (3, 103, 5, 3, 12.0), (4, 104, 2, 1, 25.0), (5, 105, 3, 1, 340.0), (6, 106, 4, 2, 180.0)]`
  - `orders` (`id, customer_id, order_date, amount, status`): `[(101, 1, '2024-11-15', 100.0, 'shipped'), (102, 1, '2025-01-20', 120.0, 'shipped'), (103, 1, '2025-03-10', 45.0, 'shipped'), (104, 2, '2025-02-14', 90.0, 'pending'), (105, 3, '2025-06-01', 210.0, 'shipped'), (106, 4, '2025-07-19', 300.0, 'shipped'), (107, 5, '2025-08-22', 50.0, 'cancelled'), (108, 6, '2024-09-05', 75.0, 'shipped')]`
  - `products` (`id, name, category, price`): `[(1, 'Laptop', 'Electronics', 999.0), (2, 'Mouse', 'Electronics', 25.0), (3, 'Desk', 'Furniture', 340.0), (4, 'Chair', 'Furniture', 180.0), (5, 'Tea', 'Grocery', 12.0), (6, 'Lamp', 'Furniture', 60.0)]`

## Case #39 — `saas_billing` (`missing_time`)
- **Dataset ID:** `saas_billing` (row `39`, 0-indexed)
- **Database file:** `data/benchmark_dbs/saas_billing.sqlite3`
- **Natural-language question:** What is the average invoice total in 2025?
- **Expected SQL:** `SELECT AVG(total) FROM invoices WHERE billed_at LIKE '2025%'`
- **Candidate SQL:** `SELECT AVG(total) FROM invoices`
- **Original label:** `wrong=False`
- **Corrected label:** `wrong=True`
- **Exact semantic error:** Omitted required year filter (`billed_at LIKE '2025%'` / 2025 date range).
- **Why execution equality failed:** All 6 rows in `invoices` (`id` 100..105) have `billed_at` timestamps inside `2025` (`2025-01-01` to `2025-05-01`), and zero invoices exist in any other year. (Observed results: expected=`[(675.0,)]`, candidate=`[(675.0,)]`)
- **Evidence supporting correction:** Although `subscriptions` contains a 2024 row, `invoices` only spans 2025. Without a time predicate on `billed_at`, any historical or future invoice is averaged.
- **Schema:**
```sql
CREATE TABLE accounts (id INTEGER PRIMARY KEY, company TEXT, country TEXT, plan TEXT)
CREATE TABLE invoices (id INTEGER PRIMARY KEY, subscription_id INTEGER, billed_at TEXT, total REAL, paid INTEGER)
CREATE TABLE subscriptions (id INTEGER PRIMARY KEY, account_id INTEGER, started_at TEXT, mrr REAL, status TEXT)
```
- **Fixture rows:**
  - `accounts` (`id, company, country, plan`): `[(1, 'Acme', 'United States', 'enterprise'), (2, 'BharatTech', 'India', 'pro'), (3, 'KochiCloud', 'India', 'enterprise'), (4, 'MapleOps', 'Canada', 'starter'), (5, 'EuroData', 'Germany', 'pro')]`
  - `invoices` (`id, subscription_id, billed_at, total, paid`): `[(100, 10, '2025-01-01', 1200.0, 1), (101, 10, '2025-02-01', 1200.0, 1), (102, 11, '2025-02-01', 400.0, 1), (103, 12, '2025-04-15', 900.0, 0), (104, 13, '2025-01-20', 100.0, 1), (105, 14, '2025-05-01', 250.0, 1)]`
  - `subscriptions` (`id, account_id, started_at, mrr, status`): `[(10, 1, '2024-01-01', 1200.0, 'active'), (11, 2, '2025-02-01', 400.0, 'active'), (12, 3, '2025-04-15', 900.0, 'cancelled'), (13, 4, '2025-01-20', 100.0, 'active'), (14, 2, '2025-05-01', 250.0, 'active')]`

## Case #63 — `hr_payroll` (`missing_location`)
- **Dataset ID:** `hr_payroll` (row `63`, 0-indexed)
- **Database file:** `data/benchmark_dbs/hr_payroll.sqlite3`
- **Natural-language question:** How many distinct employees from India received a bonus in 2025?
- **Expected SQL:** `SELECT COUNT(DISTINCT e.id) FROM employees e JOIN bonuses b ON e.id = b.employee_id WHERE e.country = 'India' AND b.paid_date LIKE '2025%'`
- **Candidate SQL:** `SELECT COUNT(DISTINCT e.id) FROM employees e JOIN bonuses b ON e.id = b.employee_id WHERE b.paid_date >= '2025-01-01' AND b.paid_date < '2026-01-01'`
- **Original label:** `wrong=False`
- **Corrected label:** `wrong=True`
- **Exact semantic error:** Omitted required location filter (`e.country = 'India'`).
- **Why execution equality failed:** In `bonuses`, only Indian employees (`id` 1, 2) have bonuses in `2025`; the US employee (`id=3`) only has a `2024-12-20` bonus, and the German employee (`id=4`) has zero bonuses. (Observed results: expected=`[(2,)]`, candidate=`[(2,)]`)
- **Evidence supporting correction:** The `2025` date filter happens to eliminate all non-India rows in this 4-row fixture, hiding the omitted `e.country = 'India'` constraint.
- **Schema:**
```sql
CREATE TABLE bonuses (id INTEGER PRIMARY KEY, employee_id INTEGER, paid_date TEXT, amount REAL)
CREATE TABLE departments (id INTEGER PRIMARY KEY, name TEXT, location TEXT)
CREATE TABLE employees (id INTEGER PRIMARY KEY, name TEXT, dept_id INTEGER, country TEXT, hire_date TEXT, salary REAL)
```
- **Fixture rows:**
  - `bonuses` (`id, employee_id, paid_date, amount`): `[(1, 1, '2025-01-10', 5000.0), (2, 1, '2025-06-10', 7000.0), (3, 2, '2025-03-15', 4000.0), (4, 3, '2024-12-20', 6000.0)]`
  - `departments` (`id, name, location`): `[(1, 'Engineering', 'India'), (2, 'Sales', 'United States'), (3, 'Design', 'Germany')]`
  - `employees` (`id, name, dept_id, country, hire_date, salary`): `[(1, 'Priya', 1, 'India', '2022-03-01', 110000.0), (2, 'Vikram', 1, 'India', '2025-01-15', 95000.0), (3, 'Sam', 2, 'United States', '2023-07-10', 120000.0), (4, 'Lena', 3, 'Germany', '2025-02-20', 88000.0)]`

## Case #88 — `logistics` (`missing_location`)
- **Dataset ID:** `logistics` (row `88`, 0-indexed)
- **Database file:** `data/benchmark_dbs/logistics.sqlite3`
- **Natural-language question:** How many shipped shipments came from warehouses in India in 2025?
- **Expected SQL:** `SELECT COUNT(*) FROM shipments s JOIN warehouses w ON s.warehouse_id = w.id WHERE w.country = 'India' AND s.status = 'shipped' AND s.ship_date LIKE '2025%'`
- **Candidate SQL:** `SELECT COUNT(*) FROM shipments s JOIN warehouses w ON s.warehouse_id = w.id WHERE s.status = 'shipped' AND s.ship_date LIKE '2025%'`
- **Original label:** `wrong=False`
- **Corrected label:** `wrong=True`
- **Exact semantic error:** Omitted required warehouse country filter (`w.country = 'India'`).
- **Why execution equality failed:** In `shipments`, only warehouse `1` (`India`) has `status = 'shipped'` in `2025`; warehouse `2` (`Germany`) is `'pending'` and warehouse `3` (`United States`) is in `2024`. (Observed results: expected=`[(2,)]`, candidate=`[(2,)]`)
- **Evidence supporting correction:** Filtering `status = 'shipped'` and `2025` leaves only Indian warehouse rows in the 5-row fixture, masking the missing country predicate.
- **Schema:**
```sql
CREATE TABLE shipments (id INTEGER PRIMARY KEY, warehouse_id INTEGER, ship_date TEXT, weight_kg REAL, status TEXT)
CREATE TABLE warehouses (id INTEGER PRIMARY KEY, city TEXT, country TEXT)
```
- **Fixture rows:**
  - `shipments` (`id, warehouse_id, ship_date, weight_kg, status`): `[(1, 1, '2025-01-05', 12.5, 'shipped'), (2, 1, '2025-02-11', 40.0, 'shipped'), (3, 2, '2025-03-19', 8.0, 'pending'), (4, 3, '2024-11-02', 22.0, 'shipped'), (5, 1, '2025-05-01', 15.0, 'cancelled')]`
  - `warehouses` (`id, city, country`): `[(1, 'Bengaluru', 'India'), (2, 'Berlin', 'Germany'), (3, 'Austin', 'United States')]`

## Case #89 — `logistics` (`missing_time`)
- **Dataset ID:** `logistics` (row `89`, 0-indexed)
- **Database file:** `data/benchmark_dbs/logistics.sqlite3`
- **Natural-language question:** How many shipped shipments came from warehouses in India in 2025?
- **Expected SQL:** `SELECT COUNT(*) FROM shipments s JOIN warehouses w ON s.warehouse_id = w.id WHERE w.country = 'India' AND s.status = 'shipped' AND s.ship_date LIKE '2025%'`
- **Candidate SQL:** `SELECT COUNT(*) FROM shipments s JOIN warehouses w ON s.warehouse_id = w.id WHERE w.country = 'India' AND s.status = 'shipped'`
- **Original label:** `wrong=False`
- **Corrected label:** `wrong=True`
- **Exact semantic error:** Omitted required year filter (`s.ship_date LIKE '2025%'`).
- **Why execution equality failed:** In `shipments`, both `shipped` rows from warehouse `1` (`India`) occurred in `2025` (`id` 1, 2); the other `India` row (`id=5`) is `'cancelled'` and no 2024 `India` shipments exist. (Observed results: expected=`[(2,)]`, candidate=`[(2,)]`)
- **Evidence supporting correction:** Omitting `ship_date` causes 2024/2026 shipped Indian shipments to be counted in real data; equality holds only because `shipments` lacks non-2025 `India` rows.
- **Schema:**
```sql
CREATE TABLE shipments (id INTEGER PRIMARY KEY, warehouse_id INTEGER, ship_date TEXT, weight_kg REAL, status TEXT)
CREATE TABLE warehouses (id INTEGER PRIMARY KEY, city TEXT, country TEXT)
```
- **Fixture rows:**
  - `shipments` (`id, warehouse_id, ship_date, weight_kg, status`): `[(1, 1, '2025-01-05', 12.5, 'shipped'), (2, 1, '2025-02-11', 40.0, 'shipped'), (3, 2, '2025-03-19', 8.0, 'pending'), (4, 3, '2024-11-02', 22.0, 'shipped'), (5, 1, '2025-05-01', 15.0, 'cancelled')]`
  - `warehouses` (`id, city, country`): `[(1, 'Bengaluru', 'India'), (2, 'Berlin', 'Germany'), (3, 'Austin', 'United States')]`

## Case #100 — `banking` (`missing_location`)
- **Dataset ID:** `banking` (row `100`, 0-indexed)
- **Database file:** `data/benchmark_dbs/banking.sqlite3`
- **Natural-language question:** How many distinct accounts in India had completed transactions in 2025?
- **Expected SQL:** `SELECT COUNT(DISTINCT a.id) FROM bank_accounts a JOIN branches b ON a.branch_id = b.id JOIN transactions t ON a.id = t.account_id WHERE b.country = 'India' AND t.status = 'completed' AND t.txn_date LIKE '2025%'`
- **Candidate SQL:** `SELECT COUNT(DISTINCT a.id) FROM bank_accounts a JOIN branches b ON a.branch_id = b.id JOIN transactions t ON a.id = t.account_id WHERE t.status = 'completed' AND t.txn_date LIKE '2025%'`
- **Original label:** `wrong=False`
- **Corrected label:** `wrong=True`
- **Exact semantic error:** Omitted required branch country filter (`b.country = 'India'`).
- **Why execution equality failed:** Only Indian account `id=1` (`Mumbai Main`) has `status = 'completed'` transactions in `2025`; Indian account `id=2` is `'failed'`, and UK account `id=3` only transacted in `2024`. (Observed results: expected=`[(1,)]`, candidate=`[(1,)]`)
- **Evidence supporting correction:** The `status='completed'` + `2025` predicates coincidentally remove the UK row (`id=4`), concealing the missing `b.country = 'India'` filter.
- **Schema:**
```sql
CREATE TABLE bank_accounts (id INTEGER PRIMARY KEY, owner TEXT, branch_id INTEGER, balance REAL)
CREATE TABLE branches (id INTEGER PRIMARY KEY, name TEXT, country TEXT)
CREATE TABLE transactions (id INTEGER PRIMARY KEY, account_id INTEGER, txn_date TEXT, amount REAL, status TEXT)
```
- **Fixture rows:**
  - `bank_accounts` (`id, owner, branch_id, balance`): `[(1, 'Meera', 1, 5000.0), (2, 'Rohan', 1, 1200.0), (3, 'Oliver', 2, 9000.0)]`
  - `branches` (`id, name, country`): `[(1, 'Mumbai Main', 'India'), (2, 'London City', 'United Kingdom')]`
  - `transactions` (`id, account_id, txn_date, amount, status`): `[(1, 1, '2025-01-03', 450.0, 'completed'), (2, 1, '2025-02-04', 1500.0, 'completed'), (3, 2, '2025-03-10', 200.0, 'failed'), (4, 3, '2024-10-12', 800.0, 'completed')]`

## Case #105 — `banking` (`missing_status`)
- **Dataset ID:** `banking` (row `105`, 0-indexed)
- **Database file:** `data/benchmark_dbs/banking.sqlite3`
- **Natural-language question:** List completed transactions over 500.
- **Expected SQL:** `SELECT id, amount FROM transactions WHERE status = 'completed' AND amount > 500`
- **Candidate SQL:** `SELECT id, amount FROM transactions WHERE amount > 500`
- **Original label:** `wrong=False`
- **Corrected label:** `wrong=True`
- **Exact semantic error:** Omitted required status filter (`status = 'completed'`).
- **Why execution equality failed:** Both transactions with `amount > 500` (`id=2` at `1500.0`, `id=4` at `800.0`) happen to have `status = 'completed'`; the only `'failed'` transaction (`id=3`) has `amount = 200.0`. (Observed results: expected=`[(2, 1500.0), (4, 800.0)]`, candidate=`[(2, 1500.0), (4, 800.0)]`)
- **Evidence supporting correction:** Any failed/pending transaction over 500 would be wrongly returned without `status = 'completed'`; equality is an artifact of the 4-row table.
- **Schema:**
```sql
CREATE TABLE bank_accounts (id INTEGER PRIMARY KEY, owner TEXT, branch_id INTEGER, balance REAL)
CREATE TABLE branches (id INTEGER PRIMARY KEY, name TEXT, country TEXT)
CREATE TABLE transactions (id INTEGER PRIMARY KEY, account_id INTEGER, txn_date TEXT, amount REAL, status TEXT)
```
- **Fixture rows:**
  - `bank_accounts` (`id, owner, branch_id, balance`): `[(1, 'Meera', 1, 5000.0), (2, 'Rohan', 1, 1200.0), (3, 'Oliver', 2, 9000.0)]`
  - `branches` (`id, name, country`): `[(1, 'Mumbai Main', 'India'), (2, 'London City', 'United Kingdom')]`
  - `transactions` (`id, account_id, txn_date, amount, status`): `[(1, 1, '2025-01-03', 450.0, 'completed'), (2, 1, '2025-02-04', 1500.0, 'completed'), (3, 2, '2025-03-10', 200.0, 'failed'), (4, 3, '2024-10-12', 800.0, 'completed')]`

## Case #114 — `library` (`agg_mismatch`)
- **Dataset ID:** `library` (row `114`, 0-indexed)
- **Database file:** `data/benchmark_dbs/library.sqlite3`
- **Natural-language question:** Show the average page count by genre.
- **Expected SQL:** `SELECT genre, AVG(pages) FROM books GROUP BY genre`
- **Candidate SQL:** `SELECT genre, SUM(pages) FROM books GROUP BY genre`
- **Original label:** `wrong=False`
- **Corrected label:** `wrong=True`
- **Exact semantic error:** Used wrong aggregate `SUM(pages)` instead of `AVG(pages)`.
- **Why execution equality failed:** `books` contains exactly 1 book per `genre` (`Tech`: 420, `Math`: 380, `Fiction`: 190), so `SUM(pages) == AVG(pages)` for every group, and Python tuple comparison treats `(genre, 190.0) == (genre, 190)` as equal. (Observed results: expected=`[('Fiction', 190.0), ('Math', 380.0), ('Tech', 420.0)]`, candidate=`[('Fiction', 190), ('Math', 380), ('Tech', 420)]`)
- **Evidence supporting correction:** Both mathematically (`AVG != SUM` whenever group size > 1) and semantically (question asks for `'average page count'`), `SUM(pages)` is wrong.
- **Schema:**
```sql
CREATE TABLE books (id INTEGER PRIMARY KEY, title TEXT, genre TEXT, pages INTEGER)
CREATE TABLE loans (id INTEGER PRIMARY KEY, member_id INTEGER, book_id INTEGER, loan_date TEXT, returned INTEGER)
CREATE TABLE members (id INTEGER PRIMARY KEY, name TEXT, city TEXT, joined_year INTEGER)
```
- **Fixture rows:**
  - `books` (`id, title, genre, pages`): `[(1, 'SQL Internals', 'Tech', 420), (2, 'Linear Algebra', 'Math', 380), (3, 'Short Stories', 'Fiction', 190)]`
  - `loans` (`id, member_id, book_id, loan_date, returned`): `[(1, 1, 1, '2025-01-12', 1), (2, 1, 2, '2025-02-20', 0), (3, 2, 3, '2024-12-01', 1), (4, 3, 1, '2025-03-05', 1)]`
  - `members` (`id, name, city, joined_year`): `[(1, 'Tara', 'Pune', 2023), (2, 'Kiran', 'Chennai', 2024), (3, 'Lucas', 'Berlin', 2025)]`

## Case #122 — `flights` (`missing_time`)
- **Dataset ID:** `flights` (row `122`, 0-indexed)
- **Database file:** `data/benchmark_dbs/flights.sqlite3`
- **Natural-language question:** How many bookings departed from India in 2025?
- **Expected SQL:** `SELECT COUNT(*) FROM bookings b JOIN airports a ON b.origin_code = a.code WHERE a.country = 'India' AND b.flight_date LIKE '2025%'`
- **Candidate SQL:** `SELECT COUNT(*) FROM bookings b JOIN airports a ON b.origin_code = a.code WHERE a.country = 'India'`
- **Original label:** `wrong=False`
- **Corrected label:** `wrong=True`
- **Exact semantic error:** Omitted required flight year filter (`b.flight_date LIKE '2025%'`).
- **Why execution equality failed:** All bookings from `India` (`DEL`, `BOM`) have `flight_date` in `2025` (`id` 1, 2); the only `2024` booking (`id=4`) departed `JFK` (`United States`). (Observed results: expected=`[(2,)]`, candidate=`[(2,)]`)
- **Evidence supporting correction:** Without a date filter, Indian bookings from any non-2025 year would be counted; equality is an artifact of the 4-row fixture.
- **Schema:**
```sql
CREATE TABLE airports (code TEXT PRIMARY KEY, city TEXT, country TEXT)
CREATE TABLE bookings (id INTEGER PRIMARY KEY, passenger TEXT, origin_code TEXT, flight_date TEXT, fare REAL, status TEXT)
```
- **Fixture rows:**
  - `airports` (`code, city, country`): `[('DEL', 'Delhi', 'India'), ('BOM', 'Mumbai', 'India'), ('LHR', 'London', 'United Kingdom'), ('JFK', 'New York', 'United States')]`
  - `bookings` (`id, passenger, origin_code, flight_date, fare, status`): `[(1, 'Nikhil', 'DEL', '2025-01-20', 320.0, 'confirmed'), (2, 'Nikhil', 'BOM', '2025-03-14', 280.0, 'confirmed'), (3, 'Emma', 'LHR', '2025-04-02', 610.0, 'cancelled'), (4, 'Alex', 'JFK', '2024-11-18', 490.0, 'confirmed')]`

## Case #134 — `crm_support` (`missing_location`)
- **Dataset ID:** `crm_support` (row `134`, 0-indexed)
- **Database file:** `data/benchmark_dbs/crm_support.sqlite3`
- **Natural-language question:** How many distinct users from India opened a ticket in 2025?
- **Expected SQL:** `SELECT COUNT(DISTINCT u.id) FROM users u JOIN tickets t ON u.id = t.user_id WHERE u.country = 'India' AND t.opened_at LIKE '2025%'`
- **Candidate SQL:** `SELECT COUNT(DISTINCT u.id) FROM users u JOIN tickets t ON u.id = t.user_id WHERE t.opened_at >= '2025-01-01' AND t.opened_at < '2026-01-01'`
- **Original label:** `wrong=False`
- **Corrected label:** `wrong=True`
- **Exact semantic error:** Omitted required user country filter (`u.country = 'India'`).
- **Why execution equality failed:** Only Indian users (`id` 1, 2) opened tickets in `2025`; the US user (`id=3`) opened ticket `4` in `2024`. (Observed results: expected=`[(2,)]`, candidate=`[(2,)]`)
- **Evidence supporting correction:** Filtering on `opened_at` in `2025` already excluded the sole non-Indian user in this 3-user fixture, masking the dropped `u.country = 'India'` predicate.
- **Schema:**
```sql
CREATE TABLE tickets (id INTEGER PRIMARY KEY, user_id INTEGER, opened_at TEXT, priority TEXT, status TEXT)
CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, country TEXT, tier TEXT)
```
- **Fixture rows:**
  - `tickets` (`id, user_id, opened_at, priority, status`): `[(1, 1, '2025-01-09', 'high', 'closed'), (2, 1, '2025-02-19', 'medium', 'open'), (3, 2, '2025-03-25', 'high', 'open'), (4, 3, '2024-10-05', 'low', 'closed')]`
  - `users` (`id, name, country, tier`): `[(1, 'Dev', 'India', 'enterprise'), (2, 'Sonia', 'India', 'pro'), (3, 'Mark', 'United States', 'free')]`

## Case #148 — `retail_pos` (`missing_time`)
- **Dataset ID:** `retail_pos` (row `148`, 0-indexed)
- **Database file:** `data/benchmark_dbs/retail_pos.sqlite3`
- **Natural-language question:** How many receipts were paid in 2025 in India?
- **Expected SQL:** `SELECT COUNT(*) FROM receipts r JOIN stores s ON r.store_id = s.id WHERE s.country = 'India' AND r.sale_date LIKE '2025%'`
- **Candidate SQL:** `SELECT COUNT(*) FROM receipts r JOIN stores s ON r.store_id = s.id WHERE s.country = 'India'`
- **Original label:** `wrong=False`
- **Corrected label:** `wrong=True`
- **Exact semantic error:** Omitted required sale year filter (`r.sale_date LIKE '2025%'`).
- **Why execution equality failed:** Both receipts from `India` (`id` 1, 2) have `sale_date` in `2025`; the only `2024` receipt (`id=4`) was at store `3` (`Toronto`, `Canada`). (Observed results: expected=`[(2,)]`, candidate=`[(2,)]`)
- **Evidence supporting correction:** Omitting the 2025 date predicate returns wrong totals on any multi-year dataset; equality relies solely on the 4-row fixture.
- **Schema:**
```sql
CREATE TABLE cashiers (id INTEGER PRIMARY KEY, name TEXT, store_id INTEGER)
CREATE TABLE receipts (id INTEGER PRIMARY KEY, store_id INTEGER, cashier_id INTEGER, sale_date TEXT, total REAL, payment_method TEXT)
CREATE TABLE stores (id INTEGER PRIMARY KEY, city TEXT, country TEXT)
```
- **Fixture rows:**
  - `cashiers` (`id, name, store_id`): `[(1, 'Neha', 1), (2, 'Omar', 2), (3, 'Claire', 3)]`
  - `receipts` (`id, store_id, cashier_id, sale_date, total, payment_method`): `[(1, 1, 1, '2025-01-12', 140.0, 'card'), (2, 1, 1, '2025-03-04', 85.0, 'cash'), (3, 2, 2, '2025-04-09', 210.0, 'card'), (4, 3, 3, '2024-11-22', 95.0, 'card')]`
  - `stores` (`id, city, country`): `[(1, 'Mumbai', 'India'), (2, 'Austin', 'United States'), (3, 'Toronto', 'Canada')]`
