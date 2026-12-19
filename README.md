# RBAC Maqolalar Portali (`rbac-articles-portal`)

Python (**Flask** + **SQLite**) asosida OOP tamoyillari va **Rollarga asoslangan kirish nazorati (RBAC)** yordamida yaratilgan maqola yozish va moderatsiya portali.

## Asosiy imkoniyatlar
- Xavfsiz ro‘yxatdan o‘tish va tizimga kirish (yangi hisoblar doim `user` roli bilan yaratiladi).
- Maqola yozish, kategoriya tanlash va **Tekshiruvda → Chop etildi / Rad etildi** moderatsiya jarayoni.
- Moderatorlar uchun saralangan navbat, filtr va majburiy rad etish izohi.
- Administrator uchun foydalanuvchilar rolini o‘zgartirish, bloklash/faollashtirish va maqolani o‘chirish.
- Barcha muhim harakatlarni yozib boruvchi **Audit jurnali** va **CSV** formatida eksport (UTF-8 BOM).

## Rollar va huquqlar matritsasi

| Amal | `user` | `moderator` | `admin` |
| :--- | :---: | :---: | :---: |
| Chop etilgan maqolalarni o‘qish | Ha | Ha | Ha |
| Yangi maqola yuborish (`create_article`) | Ha | Ha | Ha |
| Shaxsiy kabinet va o‘z maqolalari | Ha | Ha | Ha |
| Moderatsiya navbatini ko‘rish va qaror chiqarish | Yo‘q | Ha* | Ha |
| Foydalanuvchilar va audit jurnalini ko‘rish | Yo‘q | Ha | Ha |
| Audit jurnalini CSV yuklab olish | Yo‘q | Ha | Ha |
| Rolni o‘zgartirish, bloklash, maqola o‘chirish | Yo‘q | Yo‘q | Ha |

*\*Vazifalar taqsimoti (Separation of Duties): moderator o‘zi yozgan maqolani o‘zi tasdiqlay olmaydi.*

## Qo‘llanilgan xavfsizlik mexanizmlari
- **Parol xeshlash:** `PBKDF2-HMAC-SHA256` (`100_000` iteratsiya), tasodifiy `salt` (`secrets.token_hex(16)`) va `hmac.compare_digest`.
- **SQL Injection himoyasi:** barcha SQLite so‘rovlari `?` parametrlari bilan yozilgan, `PRAGMA foreign_keys = ON`.
- **CSRF himoyasi:** sessiyaga bog‘langan token (`POST` so‘rovlari `before_request` da tekshiriladi).
- **IDOR himoyasi:** nashr etilmagan maqolaga begona foydalanuvchi URL orqali kirsa `403` qaytadi va auditga `access_denied` yoziladi.
- **XSS va Cookie himoyasi:** Jinja2 avtomatik escaping (`| safe` ishlatilmagan), `HttpOnly` va `SameSite=Lax`.
- **Maxfiy sozlamalar:** `.env` orqali yuklanadi (`.gitignore` bilan himoyalangan).

## Loyiha tuzilmasi
- `security.py` — `PasswordHasher` klassi, `ROLE_PERMISSIONS`, kategoriyalar va status nomlari.
- `db.py` — `DatabaseManager` klassi (`users`, `articles`, `audit_logs` jadvallari, CSV eksport).
- `auth.py` — CSRF yordamchilari va `@login_required`, `@role_required`, `@permission_required` dekoratorlari.
- `app.py` — Flask ilova, marshrutlar, `before_request`, `context_processor` va `403`/`404` sahifalari.
- `templates/` — Jinja2 HTML shablonlari (9 ta sahifa).
- `static/style.css` — interfeys stillari.
- `.env.example` — `.env` konfiguratsiya namunasi.

## Ishga tushirish

```bash
git clone [https://github.com/sob1rkhken-hash/rbac-articles-portal.git](https://github.com/sob1rkhken-hash/rbac-articles-portal.git)
cd rbac-articles-portal
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
```

So‘ng `.env` faylida `SECRET_KEY`, `ADMIN_USERNAME` va `ADMIN_PASSWORD` qiymatlarini to‘ldirib, serverni ishga tushiring:

```bash
python app.py
```

Brauzerda `http://127.0.0.1:5000` manzilini oching.