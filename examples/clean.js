rows = await db.execute(
  "SELECT id, name FROM users WHERE id = ?",
  [userId],
);
