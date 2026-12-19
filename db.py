import csv
import io
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path


class DatabaseManager:
    """SQLite ma'lumotlar bazasi operatsiyalarini boshqaruvchi klass."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    @staticmethod
    def _now() -> str:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def init_db(self) -> None:
        with closing(self._connect()) as conn, conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'user'
                        CHECK(role IN ('user', 'moderator', 'admin')),
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER,
                    username TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL DEFAULT '-',
                    ip_address TEXT NOT NULL DEFAULT '-',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
                );

                CREATE TABLE IF NOT EXISTS articles (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    author_id INTEGER NOT NULL,
                    title TEXT NOT NULL,
                    category TEXT NOT NULL,
                    content TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending'
                        CHECK(status IN ('pending', 'approved', 'rejected')),
                    moderator_note TEXT NOT NULL DEFAULT '',
                    reviewed_by INTEGER,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (author_id) REFERENCES users(id) ON DELETE CASCADE,
                    FOREIGN KEY (reviewed_by) REFERENCES users(id) ON DELETE SET NULL
                );
                """
            )

    def seed_admin(self, username: str, password_hash: str) -> None:
        with closing(self._connect()) as conn, conn:
            exists = conn.execute(
                "SELECT id FROM users WHERE username = ?", (username,)
            ).fetchone()
            if not exists:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role, is_active, created_at) "
                    "VALUES (?, ?, 'admin', 1, ?)",
                    (username, password_hash, self._now()),
                )

    def create_user(
        self, username: str, password_hash: str, role: str = "user"
    ) -> int | None:
        try:
            with closing(self._connect()) as conn, conn:
                cur = conn.execute(
                    "INSERT INTO users (username, password_hash, role, is_active, created_at) "
                    "VALUES (?, ?, ?, 1, ?)",
                    (username, password_hash, role, self._now()),
                )
                return cur.lastrowid
        except sqlite3.IntegrityError:
            return None

    def get_user_by_username(self, username: str) -> sqlite3.Row | None:
        with closing(self._connect()) as conn:
            return conn.execute(
                "SELECT id, username, password_hash, role, is_active, created_at "
                "FROM users WHERE username = ?",
                (username,),
            ).fetchone()

    def get_user_by_id(self, user_id: int) -> sqlite3.Row | None:
        with closing(self._connect()) as conn:
            return conn.execute(
                "SELECT id, username, role, is_active, created_at "
                "FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()

    def list_users(self) -> list[sqlite3.Row]:
        with closing(self._connect()) as conn:
            return conn.execute(
                "SELECT id, username, role, is_active, created_at "
                "FROM users ORDER BY id ASC"
            ).fetchall()

    def update_user_role(self, user_id: int, new_role: str) -> bool:
        with closing(self._connect()) as conn, conn:
            cur = conn.execute(
                "UPDATE users SET role = ? WHERE id = ?",
                (new_role, user_id),
            )
            return cur.rowcount > 0

    def set_user_active(self, user_id: int, is_active: bool) -> bool:
        with closing(self._connect()) as conn, conn:
            cur = conn.execute(
                "UPDATE users SET is_active = ? WHERE id = ?",
                (1 if is_active else 0, user_id),
            )
            return cur.rowcount > 0

    # --- Maqolalar bilan ishlash ---

    def create_article(
        self, author_id: int, title: str, category: str, content: str
    ) -> int:
        now = self._now()
        with closing(self._connect()) as conn, conn:
            cur = conn.execute(
                "INSERT INTO articles (author_id, title, category, content, status, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, 'pending', ?, ?)",
                (author_id, title, category, content, now, now),
            )
            return cur.lastrowid

    def list_published_articles(self, category: str | None = None) -> list[sqlite3.Row]:
        query = (
            "SELECT a.id, a.title, a.category, a.content, a.status, a.created_at, a.updated_at, "
            "u.username AS author_name "
            "FROM articles a "
            "JOIN users u ON u.id = a.author_id "
            "WHERE a.status = 'approved'"
        )
        params: list = []
        if category:
            query += " AND a.category = ?"
            params.append(category)
        query += " ORDER BY a.updated_at DESC, a.id DESC"

        with closing(self._connect()) as conn:
            return conn.execute(query, params).fetchall()

    def list_user_articles(self, author_id: int) -> list[sqlite3.Row]:
        with closing(self._connect()) as conn:
            return conn.execute(
                "SELECT a.id, a.title, a.category, a.status, a.moderator_note, "
                "a.created_at, a.updated_at, r.username AS reviewer_name "
                "FROM articles a "
                "LEFT JOIN users r ON r.id = a.reviewed_by "
                "WHERE a.author_id = ? "
                "ORDER BY a.id DESC",
                (author_id,),
            ).fetchall()

    def list_all_articles(self, status: str | None = None) -> list[sqlite3.Row]:
        query = (
            "SELECT a.id, a.author_id, a.title, a.category, a.status, a.moderator_note, "
            "a.created_at, a.updated_at, "
            "u.username AS author_name, r.username AS reviewer_name "
            "FROM articles a "
            "JOIN users u ON u.id = a.author_id "
            "LEFT JOIN users r ON r.id = a.reviewed_by"
        )
        params: list = []
        if status:
            query += " WHERE a.status = ?"
            params.append(status)
        query += (
            " ORDER BY CASE a.status WHEN 'pending' THEN 0 WHEN 'rejected' THEN 1 ELSE 2 END, "
            "a.id DESC"
        )

        with closing(self._connect()) as conn:
            return conn.execute(query, params).fetchall()

    def get_article_by_id(self, article_id: int) -> sqlite3.Row | None:
        with closing(self._connect()) as conn:
            return conn.execute(
                "SELECT a.*, u.username AS author_name, r.username AS reviewer_name "
                "FROM articles a "
                "JOIN users u ON u.id = a.author_id "
                "LEFT JOIN users r ON r.id = a.reviewed_by "
                "WHERE a.id = ?",
                (article_id,),
            ).fetchone()

    def review_article(
        self, article_id: int, status: str, moderator_id: int, note: str
    ) -> bool:
        with closing(self._connect()) as conn, conn:
            cur = conn.execute(
                "UPDATE articles "
                "SET status = ?, moderator_note = ?, reviewed_by = ?, updated_at = ? "
                "WHERE id = ?",
                (status, note, moderator_id, self._now(), article_id),
            )
            return cur.rowcount > 0

    def delete_article(self, article_id: int) -> bool:
        with closing(self._connect()) as conn, conn:
            cur = conn.execute("DELETE FROM articles WHERE id = ?", (article_id,))
            return cur.rowcount > 0

    def get_article_stats(self, author_id: int | None = None) -> dict[str, int]:
        stats = {"total": 0, "pending": 0, "approved": 0, "rejected": 0}
        query = "SELECT status, COUNT(*) AS cnt FROM articles"
        params: list = []
        if author_id is not None:
            query += " WHERE author_id = ?"
            params.append(author_id)
        query += " GROUP BY status"

        with closing(self._connect()) as conn:
            rows = conn.execute(query, params).fetchall()

        for row in rows:
            stats[row["status"]] = row["cnt"]
            stats["total"] += row["cnt"]
        return stats

    # --- Audit jurnali ---

    def log_event(
        self,
        user_id: int | None,
        username: str,
        action: str,
        target: str = "-",
        ip_address: str = "-",
    ) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute(
                "INSERT INTO audit_logs (user_id, username, action, target, ip_address, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (user_id, username, action, target, ip_address, self._now()),
            )

    def list_audit_logs(self, limit: int = 50) -> list[sqlite3.Row]:
        with closing(self._connect()) as conn:
            return conn.execute(
                "SELECT id, user_id, username, action, target, ip_address, created_at "
                "FROM audit_logs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()

    def export_audit_csv(self) -> str:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT id, user_id, username, action, target, ip_address, created_at "
                "FROM audit_logs ORDER BY id DESC"
            ).fetchall()

        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            ["ID", "User ID", "Foydalanuvchi", "Amal", "Obyekt", "IP manzil", "Vaqt"]
        )
        for row in rows:
            writer.writerow(
                [
                    row["id"],
                    row["user_id"],
                    row["username"],
                    row["action"],
                    row["target"],
                    row["ip_address"],
                    row["created_at"],
                ]
            )
        return buf.getvalue()