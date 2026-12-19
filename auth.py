import hmac
import secrets
from functools import wraps

from flask import abort, current_app, flash, g, redirect, request, session, url_for

from security import has_permission


def get_csrf_token() -> str:
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_hex(16)
        session["_csrf_token"] = token
    return token


def validate_csrf() -> bool:
    sent = request.form.get("csrf_token", "")
    saved = session.get("_csrf_token", "")
    return bool(saved) and hmac.compare_digest(sent, saved)


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if g.user is None:
            flash("Avval tizimga kiring.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapper


def role_required(*allowed_roles: str):
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if g.user is None:
                flash("Avval tizimga kiring.", "warning")
                return redirect(url_for("login"))
            if g.user["role"] not in allowed_roles:
                current_app.config["DB"].log_event(
                    g.user["id"],
                    g.user["username"],
                    "access_denied",
                    f"{request.method} {request.path} (kerakli rol: {', '.join(allowed_roles)})",
                    request.remote_addr or "-",
                )
                abort(403)
            return view(*args, **kwargs)

        return wrapper

    return decorator


def permission_required(permission: str):
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if g.user is None:
                flash("Avval tizimga kiring.", "warning")
                return redirect(url_for("login"))
            if not has_permission(g.user["role"], permission):
                current_app.config["DB"].log_event(
                    g.user["id"],
                    g.user["username"],
                    "access_denied",
                    f"{request.method} {request.path} (kerakli huquq: {permission})",
                    request.remote_addr or "-",
                )
                abort(403)
            return view(*args, **kwargs)

        return wrapper

    return decorator