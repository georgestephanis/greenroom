-- Pages may only add rows (access: insert). Nobody can read messages from the page; the agent or a
-- person reads them with db_query.
CREATE TABLE messages (id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL, topic TEXT, message TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
