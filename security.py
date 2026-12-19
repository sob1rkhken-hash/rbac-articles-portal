import hashlib
import hmac
import secrets

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "user": {"view_dashboard", "create_article"},
    "moderator": {
        "view_dashboard",
        "create_article",
        "moderate_articles",
        "view_users",
        "view_audit",
        "export_audit",
    },
    "admin": {
        "view_dashboard",
        "create_article",
        "moderate_articles",
        "delete_articles",
        "view_users",
        "view_audit",
        "export_audit",
        "manage_users",
    },
}

VALID_ROLES = tuple(ROLE_PERMISSIONS.keys())

ARTICLE_CATEGORIES = ("Texnologiya", "Xavfsizlik", "Ta'lim", "Yangilik", "Boshqa")

STATUS_LABELS = {
    "pending": "Tekshiruvda",
    "approved": "Chop etildi",
    "rejected": "Rad etildi",
}


class PasswordHasher:
    """Tuzli PBKDF2-HMAC-SHA256 asosida parol xeshlash va tekshirish klassi."""

    def __init__(self, iterations: int = 100_000) -> None:
        self.iterations = iterations

    def hash_password(self, password: str) -> str:
        salt = secrets.token_hex(16)
        derived = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            self.iterations,
        )
        return f"pbkdf2_sha256${self.iterations}${salt}${derived.hex()}"

    def verify_password(self, password: str, stored_hash: str) -> bool:
        try:
            algo, iter_str, salt, expected_hex = stored_hash.split("$")
            if algo != "pbkdf2_sha256":
                return False
            derived = hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                salt.encode("utf-8"),
                int(iter_str),
            )
            return hmac.compare_digest(derived.hex(), expected_hex)
        except ValueError:
            return False


def has_permission(role: str, permission: str) -> bool:
    return permission in ROLE_PERMISSIONS.get(role, set())