import sqlite3

c = sqlite3.connect("data/intelforge.db")
print("schema:", c.execute("PRAGMA table_info(investigations)").fetchall())
print("id 13:", c.execute("SELECT id, session_id, target FROM investigations WHERE id=13").fetchone())
print("count a:", c.execute("SELECT COUNT(*) FROM investigations WHERE session_id=?", ("session-user-a-12345678",)).fetchone())
print("count b:", c.execute("SELECT COUNT(*) FROM investigations WHERE session_id=?", ("session-user-b-87654321",)).fetchone())
print("count null:", c.execute("SELECT COUNT(*) FROM investigations WHERE session_id IS NULL").fetchone())
