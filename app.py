import os
import re
from pathlib import Path

from dotenv import load_dotenv
from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    redirect,
    render_template,
    render_template_string,
    request,
    session,
    url_for,
)

from auth import (
    get_csrf_token,
    login_required,
    permission_required,
    role_required,
    validate_csrf,
)
from db import DatabaseManager
from security import (
    ARTICLE_CATEGORIES,
    ROLE_PERMISSIONS,
    STATUS_LABELS,
    VALID_ROLES,
    PasswordHasher,
    has_permission,
)

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

SECRET_KEY = os.getenv("SECRET_KEY")
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD")

if not SECRET_KEY or not ADMIN_USERNAME or not ADMIN_PASSWORD:
    raise ValueError(
        ".env faylida SECRET_KEY, ADMIN_USERNAME va ADMIN_PASSWORD to'liq ko'rsatilishi shart!"
    )

app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

hasher = PasswordHasher()
db = DatabaseManager(BASE_DIR / "rbac.db")
db.init_db()
db.seed_admin(ADMIN_USERNAME, hasher.hash_password(ADMIN_PASSWORD))
app.config["DB"] = db

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,30}$")


@app.before_request
def load_user_and_check_csrf() -> None:
    g.user = None
    user_id = session.get("user_id")
    if user_id is not None:
        user = db.get_user_by_id(user_id)
        if user and user["is_active"] == 1:
            g.user = user
        else:
            session.clear()

    if request.method == "POST" and not validate_csrf():
        abort(403)


@app.context_processor
def inject_globals() -> dict:
    def can(permission: str) -> bool:
        return bool(g.user) and has_permission(g.user["role"], permission)

    pending_count = 0
    if can("moderate_articles"):
        pending_count = db.get_article_stats()["pending"]

    return {
        "current_user": g.user,
        "csrf_token": get_csrf_token,
        "can": can,
        "status_labels": STATUS_LABELS,
        "pending_count": pending_count,
    }


@app.route("/")
def index():
    return redirect(url_for("dashboard") if g.user else url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if not USERNAME_RE.fullmatch(username):
            flash(
                "Login 3–30 ta belgi (lotin harflari, raqam yoki _) bo'lishi kerak.",
                "danger",
            )
        elif len(password) < 6:
            flash("Parol kamida 6 ta belgidan iborat bo'lishi kerak.", "danger")
        elif password != confirm:
            flash("Parollar bir-biriga mos kelmadi.", "danger")
        else:
            pw_hash = hasher.hash_password(password)
            new_id = db.create_user(username, pw_hash, role="user")
            if new_id is None:
                flash("Bu login allaqachon band.", "danger")
            else:
                db.log_event(
                    new_id, username, "register", "role=user", request.remote_addr or "-"
                )
                flash(
                    "Ro'yxatdan o'tish muvaffaqiyatli! Endi tizimga kiring.", "success"
                )
                return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        ip = request.remote_addr or "-"

        if not username or not password:
            flash("Login va parolni kiriting.", "warning")
            return render_template("login.html")

        user = db.get_user_by_username(username)
        if not user or not hasher.verify_password(password, user["password_hash"]):
            db.log_event(None, username[:30], "login_failed", "-", ip)
            flash("Login yoki parol noto'g'ri.", "danger")
            return render_template("login.html")

        if user["is_active"] != 1:
            db.log_event(user["id"], user["username"], "login_blocked", "-", ip)
            flash("Hisobingiz administrator tomonidan bloklangan.", "danger")
            return render_template("login.html")

        session.clear()
        session["user_id"] = user["id"]
        get_csrf_token()
        db.log_event(
            user["id"], user["username"], "login_success", f"role={user['role']}", ip
        )
        flash(f"Xush kelibsiz, {user['username']}!", "success")
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    db.log_event(
        g.user["id"], g.user["username"], "logout", "-", request.remote_addr or "-"
    )
    session.clear()
    flash("Tizimdan chiqdingiz.", "info")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    perms = sorted(ROLE_PERMISSIONS.get(g.user["role"], set()))
    my_articles = db.list_user_articles(g.user["id"])
    my_stats = db.get_article_stats(author_id=g.user["id"])
    return render_template(
        "dashboard.html",
        permissions=perms,
        my_articles=my_articles,
        my_stats=my_stats,
    )


# --- Maqolalar bo'limi ---


@app.route("/articles")
@login_required
def articles():
    selected = request.args.get("category", "").strip()
    active_category = selected if selected in ARTICLE_CATEGORIES else None
    items = db.list_published_articles(category=active_category)
    return render_template(
        "articles.html",
        articles=items,
        categories=ARTICLE_CATEGORIES,
        active_category=active_category,
    )


@app.route("/articles/new", methods=["GET", "POST"])
@permission_required("create_article")
def new_article():
    form_data = {"title": "", "category": ARTICLE_CATEGORIES[0], "content": ""}

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        category = request.form.get("category", "").strip()
        content = request.form.get("content", "").strip()
        form_data = {"title": title, "category": category, "content": content}

        if len(title) < 5 or len(title) > 120:
            flash("Sarlavha 5–120 ta belgi oralig'ida bo'lishi kerak.", "danger")
        elif category not in ARTICLE_CATEGORIES:
            flash("Noto'g'ri kategoriya tanlandi.", "danger")
        elif len(content) < 20 or len(content) > 5000:
            flash("Maqola matni 20–5000 ta belgi oralig'ida bo'lishi kerak.", "danger")
        else:
            article_id = db.create_article(g.user["id"], title, category, content)
            db.log_event(
                g.user["id"],
                g.user["username"],
                "article_created",
                f"#{article_id} ({title[:40]})",
                request.remote_addr or "-",
            )
            flash(
                "Maqolangiz tekshiruvga yuborildi. Moderator tasdiqlagach chop etiladi.",
                "success",
            )
            return redirect(url_for("dashboard"))

    return render_template(
        "article_form.html",
        categories=ARTICLE_CATEGORIES,
        form_data=form_data,
    )


@app.route("/articles/<int:article_id>")
@login_required
def article_detail(article_id: int):
    article = db.get_article_by_id(article_id)
    if not article:
        abort(404)

    is_author = article["author_id"] == g.user["id"]
    is_mod = has_permission(g.user["role"], "moderate_articles")

    if article["status"] != "approved" and not is_author and not is_mod:
        db.log_event(
            g.user["id"],
            g.user["username"],
            "access_denied",
            f"GET /articles/{article_id} (begona nashr etilmagan maqola)",
            request.remote_addr or "-",
        )
        abort(403)

    can_review = is_mod and (not is_author or g.user["role"] == "admin")
    return render_template(
        "article_detail.html",
        article=article,
        is_author=is_author,
        is_mod=is_mod,
        can_review=can_review,
    )


# --- Moderatsiya bo'limi ---


@app.route("/moderation")
@permission_required("moderate_articles")
def moderation_panel():
    selected = request.args.get("status", "all").strip()
    active_status = selected if selected in STATUS_LABELS else None
    items = db.list_all_articles(status=active_status)
    stats = db.get_article_stats()
    return render_template(
        "moderation.html",
        articles=items,
        stats=stats,
        active_status=active_status or "all",
    )


@app.route("/articles/<int:article_id>/review", methods=["POST"])
@permission_required("moderate_articles")
def review_article(article_id: int):
    article = db.get_article_by_id(article_id)
    if not article:
        abort(404)

    if article["author_id"] == g.user["id"] and g.user["role"] != "admin":
        flash(
            "O'zingiz yozgan maqolani o'zingiz tasdiqlay olmaysiz (vazifalar taqsimoti qoidasi).",
            "warning",
        )
        return redirect(url_for("article_detail", article_id=article_id))

    action = request.form.get("action", "").strip()
    note = request.form.get("moderator_note", "").strip()[:500]
    redirect_to = request.form.get("redirect_to", "")

    if action not in ("approved", "rejected"):
        flash("Noto'g'ri qaror turi.", "danger")
        return redirect(url_for("article_detail", article_id=article_id))

    if action == "rejected" and not note:
        flash("Rad etish sababini izoh maydoniga yozing.", "warning")
        return redirect(url_for("article_detail", article_id=article_id))

    db.review_article(article_id, action, g.user["id"], note)
    db.log_event(
        g.user["id"],
        g.user["username"],
        f"article_{action}",
        f"#{article_id} ({article['title'][:40]})",
        request.remote_addr or "-",
    )
    msg = (
        "Maqola tasdiqlandi va chop etildi!"
        if action == "approved"
        else "Maqola rad etildi va muallifga izoh yuborildi."
    )
    flash(msg, "success" if action == "approved" else "info")

    if redirect_to == "moderation":
        return redirect(url_for("moderation_panel"))
    return redirect(url_for("article_detail", article_id=article_id))


@app.route("/articles/<int:article_id>/delete", methods=["POST"])
@permission_required("delete_articles")
def delete_article(article_id: int):
    article = db.get_article_by_id(article_id)
    if not article:
        abort(404)

    db.delete_article(article_id)
    db.log_event(
        g.user["id"],
        g.user["username"],
        "article_deleted",
        f"#{article_id} ({article['title'][:40]})",
        request.remote_addr or "-",
    )
    flash(f"#{article_id} raqamli maqola bazadan o'chirildi.", "info")
    return redirect(url_for("moderation_panel"))


# --- Admin va Audit bo'limi ---


@app.route("/admin")
@permission_required("view_users")
def admin_panel():
    users = db.list_users()
    logs = db.list_audit_logs(limit=50)
    return render_template(
        "admin.html", users=users, logs=logs, valid_roles=VALID_ROLES
    )


@app.route("/admin/users/<int:user_id>/role", methods=["POST"])
@role_required("admin")
def change_role(user_id: int):
    new_role = request.form.get("role", "").strip()
    if user_id == g.user["id"]:
        flash("Xavfsizlik uchun o'z rolingizni o'zgartira olmaysiz.", "warning")
        return redirect(url_for("admin_panel"))

    if new_role not in VALID_ROLES:
        flash("Noto'g'ri rol tanlandi.", "danger")
        return redirect(url_for("admin_panel"))

    target = db.get_user_by_id(user_id)
    if not target:
        flash("Foydalanuvchi topilmadi.", "danger")
        return redirect(url_for("admin_panel"))

    db.update_user_role(user_id, new_role)
    db.log_event(
        g.user["id"],
        g.user["username"],
        "role_changed",
        f"{target['username']}: {target['role']} -> {new_role}",
        request.remote_addr or "-",
    )
    flash(f"{target['username']} roli '{new_role}' ga o'zgartirildi.", "success")
    return redirect(url_for("admin_panel"))


@app.route("/admin/users/<int:user_id>/toggle", methods=["POST"])
@role_required("admin")
def toggle_user(user_id: int):
    if user_id == g.user["id"]:
        flash("O'zingizni bloklay olmaysiz.", "warning")
        return redirect(url_for("admin_panel"))

    target = db.get_user_by_id(user_id)
    if not target:
        flash("Foydalanuvchi topilmadi.", "danger")
        return redirect(url_for("admin_panel"))

    new_status = target["is_active"] != 1
    db.set_user_active(user_id, new_status)
    action = "user_unblocked" if new_status else "user_blocked"
    db.log_event(
        g.user["id"],
        g.user["username"],
        action,
        target["username"],
        request.remote_addr or "-",
    )
    holat = "faollashtirildi" if new_status else "bloklandi"
    flash(f"{target['username']} {holat}.", "info")
    return redirect(url_for("admin_panel"))


@app.route("/admin/audit/export")
@permission_required("export_audit")
def export_audit():
    db.log_event(
        g.user["id"],
        g.user["username"],
        "export_audit",
        "audit_logs.csv",
        request.remote_addr or "-",
    )
    csv_data = "\ufeff" + db.export_audit_csv()
    return Response(
        csv_data,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=audit_logs.csv"},
    )


@app.errorhandler(403)
def forbidden(_error):
    html = """
    {% extends "base.html" %}
    {% block content %}
    <div class="card narrow">
        <h1>403 — Ruxsat berilmadi</h1>
        <p class="muted">Sizda ushbu bo'limga kirish huquqi yo'q (yoki so'rov tasdiqlash tokeni eskirgan).</p>
        <a class="btn" href="{{ url_for('index') }}">Bosh sahifaga qaytish</a>
    </div>
    {% endblock %}
    """
    return render_template_string(html), 403


@app.errorhandler(404)
def not_found(_error):
    html = """
    {% extends "base.html" %}
    {% block content %}
    <div class="card narrow">
        <h1>404 — Sahifa topilmadi</h1>
        <p class="muted">So'ralgan manzil mavjud emas.</p>
        <a class="btn" href="{{ url_for('index') }}">Bosh sahifaga qaytish</a>
    </div>
    {% endblock %}
    """
    return render_template_string(html), 404


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)