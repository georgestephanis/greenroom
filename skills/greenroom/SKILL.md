---
name: greenroom
description: Publish and maintain sites on a greenroom instance over MCP, including pages backed by the per-space SQLite database. Use when an agent needs to host a report, dashboard, status page or small tool for a team on greenroom, give it shared or updatable data, or refresh it without republishing.
---

# greenroom for agents

greenroom hosts static sites ("spaces") for a small team. You publish over MCP; every publish is a version
the team can diff and roll back. A space can also have a SQLite database that its own pages read and,
where a person allows it, write.

Setup directions for connecting are at `{instance}/llms.txt`. This skill is about what to build once you
are connected.

## Before you start

- Call `list_spaces`. Reuse a fitting space rather than making a new one; `create_space` adds the new
  space to your access.
- Pages run in a sandbox with an opaque origin: no localStorage, sessionStorage, IndexedDB or cookies.
  Keep state in the space's database instead (below).
- Open links to other sites (Gmail, ClickUp, Google Docs...) in a new tab with `target="_blank" rel="noopener"`
  (or `window.open(url, '_blank', 'noopener')`). If the page is framed, a plain link loads inside the frame,
  and most apps refuse to be framed.
- Use relative paths (`app.css`, `_gr/db.js`), never root paths: the site lives under `/s/{slug}/`.
- If the files are already on disk (a build output, a generated data file, images), publish them with
  `create_upload_link` instead of pasting them into `publish`: it returns a single-use URL (10 minutes)
  and you send a zip yourself, `cd site && zip -qr - . | curl --fail-with-body -T - "$url"`. The bytes
  never pass through your context, so nothing is retyped or truncated. Give `base: "live"` to change
  only the files in the zip; `delete` and `message` work as in `publish`.
- A space is visible to the whole team. Share links (`create_share_link`, needs `share`) reach people
  outside it, and a share-link viewer can do whatever the page can do, database included.

## Choose the shape

| You want | Use |
| --- | --- |
| A report or document that changes rarely | A plain static page. Republish to change it. |
| A page an agent refreshes often (status, punch list, dashboard) | Data in the database, tables **read** to pages. The page stays the same; only rows change. See [status page](#recipe-a-page-an-agent-refreshes). |
| A page people change together (checklist, sign-off, notes) | A table **read+insert** or **read+write** to pages. See [shared checklist](#recipe-a-page-people-change). |
| A form whose answers stay private (contact form, survey, petition) | An **insert**-only table, plus read-only **views** for whatever the page should show (totals, the latest few names). See [forms](#recipe-forms-whose-answers-stay-private). |

A static page that embeds a large JSON blob works, but every refresh is a new version holding the whole
page. With the data in the database, the page is published once and history stays readable.

## The database

Needs the `db` permission. An admin has to enable the sqlite plugin for the instance first.

| Tool | Does |
| --- | --- |
| `configure_plugin` | `{ slug, plugin: "sqlite", enabled: true }` switches it on for the space. `settings: { tables: { name: level } }` sets what pages may do with a table or view: `off` (default), `insert` (add rows, never read them), `read`, `read+insert`, `read+write`. Merges per table; `off` removes one. Any level that lets pages add or change rows needs `share` as well as `db`. |
| `db_exec` | Changes: INSERT, UPDATE, DELETE, REPLACE, CREATE, DROP, ALTER, WITH. Creates the database on first use. |
| `db_query` | One read-only SELECT, WITH or EXPLAIN, up to 1000 rows. |
| `db_schema` | Tables, columns and each table's page access. |
| `db_checkpoint` | Snapshots: `create`, `list`, `restore` (snapshots first). |

Rules that shape how you write SQL:

- **One statement per string.** Pass an array to run several in one transaction.
- **Text containing `;` must be a `?` parameter**, and `params` only apply when `sql` is a single
  string. So a batch of inserts with arbitrary text is one multi-row `INSERT … VALUES (?,?),(?,?)` per
  call, not an array. Keep each statement under about 30,000 parameters.
- Because of that, a large refresh can't be one transaction. Write it under a new revision number and
  flip a pointer last (the status page recipe does this).

### From the page

```html
<script src="_gr/db.js"></script>
<script>
(async () => {  // a classic script (db.js needs document.currentScript), so no top-level await
  const db = window.greenroom.db;
  const rows = await db.select('tasks', { where: [{ col: 'status', op: '=', value: 'open' }], order: [{ col: 'id' }], limit: 1000, offset: 0 });
  await db.insert('notes', { body: 'Hello' });                                  // insert, read+insert or read+write
  await db.update('tasks', { done: 1 }, [{ col: 'id', op: '=', value: 7 }]);     // read+write
  await db.delete('tasks', [{ col: 'id', op: '=', value: 7 }]);                  // read+write
})();
</script>
```

- Pages never send SQL. Filters are `=`, `!=`, `<`, `<=`, `>`, `>=`, `like`, joined with AND.
- `select` returns 100 rows unless you pass `limit` (at most 1000). Page with `offset` whenever a table
  can grow past that, or rows silently go missing.
- `update` and `delete` need at least one filter.
- A table set to `off` is invisible to pages, as if it didn't exist.
- **Views** take an access level like tables, and pages can only ever read them. A view is how a page shows part of a table it can't read: counts, averages, the latest few rows, chosen columns.
- greenroom adds a token to each page it serves; `db.js` sends it and keeps it fresh, so a page in use keeps
  working for up to a day (4 hours idle). On a team-only or link space it dies at once when the viewer loses access
  (signed out, link revoked); on a public space anyone can get one by opening the page.
- When a token is refused, the error `db.js` throws has a plain-language `message` that tells the person what to
  do (copy what they typed, reload), plus `status` 401 and a `code`: `token_expired`, `access_ended` or
  `token_invalid`. Show `err.message` near the form, and keep what they typed in the box.
- To record who changed a row, name the columns the server should fill in with the `stamp` setting (needs
  `share` as well as `db`): `settings: { stamp: { tasks: { updated_by: "name", updated_by_id: "id" } } }`.
  Every insert and update from a page sets them to the signed-in person's display name and user id.
  - The page must leave those columns out; sending one is a 400. Read them back like any other column.
  - Share-link viewers, and everyone on a public space (members too), are stamped NULL, so don't make the
    columns `NOT NULL` if they can write.
  - Create the columns first: naming a missing one makes every page write to that table fail with an error that says so.
  - Anyone who can read the table sees the names, share-link viewers included.
  - `db_exec` is not stamped (set the column yourself), and a deleted row takes its stamp with it.
  - Merges per table: send all of a table's stamped columns each time; `{ tasks: "off" }` removes them.

## Recipe: a page an agent refreshes

Worked example: [`examples/status-page/`](../../examples/status-page/). `status-db.mjs` saves any JSON
object to the space's database and loads it back exactly; `index.html` rebuilds the object in the
browser and draws it.

```bash
GREENROOM_URL=https://greenroom.example.com GREENROOM_TOKEN=gra_… \
  node examples/status-page/status-db.mjs save my-status data.json "Thursday refresh"
```

How it is stored:

- Each top-level list in the object becomes a table, one row per item, ordered by `pos`. Other
  top-level values go in a `page` table.
- Every field is stored as its JSON value and a missing field as NULL, so mixed types (a field that is
  sometimes `true` and sometimes a list) and nested lists survive the round trip. In SQL, read one with
  `json_extract(col, '$')`.
- Rows carry `rev`. A save writes revision N+1, reads it back and compares, then sets `meta.rev`. The
  page reads `meta.rev` first, so it never sees a half-written save. Two older revisions are kept.
- The helper sets every table it writes to `read` for pages, and nothing writable.

To change the data, load it, change the object, save it. Republish `index.html` only to change how the
page looks.

To move an existing page that embeds its data: save the embedded object with the helper, swap
`JSON.parse(document.getElementById('data').textContent)` for `await loadData()`, and compare the
rendered text of both versions before you tell anyone it's done.

## Recipe: a page people change

Worked example: [`examples/shared-checklist/`](../../examples/shared-checklist/). Use this when the people using the page should see and change the same rows; for forms, see the next recipe.

```
configure_plugin { slug, plugin: "sqlite", enabled: true }
db_exec          { slug, sql: ["CREATE TABLE checklist (id INTEGER PRIMARY KEY, item TEXT NOT NULL, done INTEGER NOT NULL DEFAULT 0, updated_at TEXT, updated_by TEXT)",
                              "INSERT INTO checklist (item) VALUES ('First item')"] }
configure_plugin { slug, plugin: "sqlite", settings: { tables: { checklist: "read+write" }, stamp: { checklist: { updated_by: "name" } } } }   // needs share
publish          { slug, files: [{ path: "index.html", content: … }] }
```

Give people the narrowest level that works: `read+insert` for a guestbook or a list people add to,
`read+write` only when they need to tick, edit or remove rows. Anyone who can open the page, share-link
viewers included, gets that level.

## Recipe: forms whose answers stay private

The answers go in a table set to **insert**: the page can add a row but never read one, so one person
never sees another's answers. What the page should show comes from **views** set to **read**. You (or a
person with `db`) read the full rows with `db_query`. Each example has a `setup.sql`; run its statements
as one `db_exec` array, then set the access shown.

| Example | Collects | Page shows | Access |
| --- | --- | --- | --- |
| [`contact-form/`](../../examples/contact-form/) | name, email, topic, message | a thank-you | `messages: insert` |
| [`survey/`](../../examples/survey/) | a 1–5 rating, a choice, a private comment | live totals and an average, as bars | `responses: insert`, `survey_summary`, `survey_ratings`, `survey_channels: read` |
| [`petition/`](../../examples/petition/) | name, email, town, comment | the five latest names and the total | `signatures: insert`, `petition_recent`, `petition_total: read` |

```sql
CREATE TABLE signatures (id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE VIEW petition_recent AS SELECT name, created_at FROM signatures ORDER BY id DESC LIMIT 5;
CREATE VIEW petition_total AS SELECT count(*) AS signed FROM signatures;
```

- Constraints (`NOT NULL`, `CHECK`) still apply to rows a page inserts, so validate in SQL, not only in
  the form.
- Anyone who can open the page can submit, as often as they like. There is no per-person limit or
  CAPTCHA; keep forms that face the public small and check the rows.
- To change what the page shows, change the view (`DROP VIEW`, `CREATE VIEW`). The page and the rows
  stay as they are.

## Checking your work

- `db_query` what you wrote; don't assume.
- Open the page as a person would. A navigation started from inside a sandboxed page does not carry the
  team's session, so open the space's URL directly.
- `list_versions` and `db_checkpoint list` show what you changed. `rollback` and
  `db_checkpoint restore` undo it.
