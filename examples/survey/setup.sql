-- Answers go in an insert-only table: one respondent never sees another's comment.
CREATE TABLE responses (id INTEGER PRIMARY KEY, rating INTEGER NOT NULL CHECK (rating BETWEEN 1 AND 5), channel TEXT NOT NULL, comment TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
-- The page reads only these totals (access: read).
CREATE VIEW survey_summary AS SELECT count(*) AS responses, round(avg(rating), 2) AS avg_rating FROM responses;
CREATE VIEW survey_ratings AS SELECT rating, count(*) AS n FROM responses GROUP BY rating;
CREATE VIEW survey_channels AS SELECT channel, count(*) AS n FROM responses GROUP BY channel;
