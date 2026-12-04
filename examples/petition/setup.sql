-- Signatures hold more than the page shows (email, comment); pages may only add them (access: insert).
CREATE TABLE signatures (id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL, city TEXT, comment TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
-- What the page shows (access: read): the five latest first names and the total.
CREATE VIEW petition_recent AS SELECT name, created_at FROM signatures ORDER BY id DESC LIMIT 5;
CREATE VIEW petition_total AS SELECT count(*) AS signed FROM signatures;
