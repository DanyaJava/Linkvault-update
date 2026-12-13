import html, ipaddress, json, os, re, secrets, socket, sqlite3, tempfile
from functools import wraps
from urllib.error import URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from flask import (Flask, Response, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# статика лежит в public/: так её отдаёт и Flask локально, и CDN на Vercel
app = Flask(__name__, static_folder="public", static_url_path="")
app.secret_key = os.environ.get("SECRET_KEY", "change-me-before-deploy")  # в продакшене задай SECRET_KEY
# база лежит рядом с app.py, независимо от того, откуда запущен сервер.
# Если рядом писать нельзя (например, на Vercel), база уходит во временную папку.
if os.environ.get("VERCEL") or not os.access(BASE_DIR, os.W_OK):
    _default_db = os.path.join(tempfile.gettempdir(), "linkvault.db")
else:
    _default_db = os.path.join(BASE_DIR, "linkvault.db")
DB = os.environ.get("LINKVAULT_DB", _default_db)
COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
DEFAULT_COLOR = "#ff5a1f"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS collections(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, name TEXT NOT NULL, color TEXT DEFAULT '#ff5a1f');
CREATE TABLE IF NOT EXISTS links(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, collection_id INTEGER,
  url TEXT NOT NULL, title TEXT, note TEXT DEFAULT '', tags TEXT DEFAULT '',
  pinned INTEGER DEFAULT 0, is_public INTEGER DEFAULT 0,
  created TEXT DEFAULT CURRENT_TIMESTAMP);
"""


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
        # SQLite сам не умеет сравнивать кириллицу без учёта регистра
        g.db.create_function("lc", 1, lambda s: (s or "").casefold())
    return g.db


@app.teardown_appcontext
def close_db(_):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def init():
    with sqlite3.connect(DB) as conn:
        conn.executescript(SCHEMA)
        # миграция: в старых базах нет колонки is_public
        cols = {r[1] for r in conn.execute("PRAGMA table_info(links)")}
        if "is_public" not in cols:
            conn.execute("ALTER TABLE links ADD COLUMN is_public INTEGER DEFAULT 0")


init()


# ---------- защита и служебное ----------
def login_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if "uid" not in session:
            return redirect(url_for("login"))
        return f(*a, **kw)
    return wrapper


def csrf_token():
    """Токен для скрытого поля _csrf во всех POST-формах."""
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def protect_csrf():
    if request.method == "POST":
        expected = session.get("_csrf")
        sent = request.form.get("_csrf", "")
        if not expected or not secrets.compare_digest(sent.encode(), expected.encode()):
            abort(400)


@app.errorhandler(400)
@app.errorhandler(404)
@app.errorhandler(500)
def show_error(e):
    code = getattr(e, "code", 500)
    msgs = {400: "Форма устарела или неверна. Обнови страницу и попробуй ещё раз.",
            404: "Такой страницы нет.",
            500: "Что-то пошло не так на сервере."}
    return render_template("error.html", code=code, msg=msgs.get(code, "Ошибка.")), code


@app.template_filter("domain")
def domain(url):
    return urlparse(url).netloc.removeprefix("www.")


def is_safe_url(url):
    """Разрешает только http(s) на публичные адреса (защита от SSRF)."""
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        return False
    try:
        infos = socket.getaddrinfo(p.hostname, p.port or (443 if p.scheme == "https" else 80))
        return all(ipaddress.ip_address(i[4][0]).is_global for i in infos)
    except (OSError, ValueError):
        return False


class _SafeRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not is_safe_url(newurl):
            raise URLError("небезопасный редирект")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_title(url):
    """Пытается достать <title> страницы. Если не вышло — вернёт пустую строку."""
    if not is_safe_url(url):
        return ""
    try:
        req = Request(url, headers={"User-Agent": "Mozilla/5.0 LinkVault"})
        page = build_opener(_SafeRedirect).open(req, timeout=4).read(200_000).decode("utf-8", "ignore")
        m = re.search(r"<title[^>]*>(.*?)</title>", page, re.S | re.I)
        return " ".join(html.unescape(m.group(1)).split())[:200] if m else ""
    except Exception:
        return ""


# ---------- авторизация ----------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "")
        if len(u) < 3 or len(p) < 6:
            flash("Логин от 3 символов, пароль от 6.")
        else:
            try:
                cur = db().execute("INSERT INTO users(username,password) VALUES(?,?)",
                                   (u, generate_password_hash(p)))
                db().commit()
            except sqlite3.IntegrityError:
                flash("Такой логин уже занят.")
            else:
                session.clear()
                session["uid"], session["user"] = cur.lastrowid, u
                return redirect(url_for("home"))
    return render_template("auth.html", mode="register")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        row = db().execute("SELECT * FROM users WHERE username=?",
                           (request.form.get("username", "").strip(),)).fetchone()
        if row and check_password_hash(row["password"], request.form.get("password", "")):
            session.clear()
            session["uid"], session["user"] = row["id"], row["username"]
            return redirect(url_for("home"))
        flash("Неверный логин или пароль.")
    return render_template("auth.html", mode="login")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("explore"))


# ---------- открытая главная ----------
@app.route("/")
def explore():
    """Публичная лента: доступна без входа, показывает только ссылки с is_public=1."""
    q = request.args.get("q", "").strip()
    tag = request.args.get("tag")

    sql = ("SELECT l.id, l.url, l.title, l.note, l.tags, l.created, u.username "
           "FROM links l JOIN users u ON u.id=l.user_id WHERE l.is_public=1")
    args = []
    if q:
        sql += " AND (lc(l.title) LIKE ? OR lc(l.url) LIKE ? OR lc(l.note) LIKE ?)"
        args += [f"%{q.casefold()}%"] * 3
    if tag:
        sql += " AND ','||l.tags||',' LIKE ?"
        args.append(f"%,{tag},%")
    sql += " ORDER BY l.created DESC, l.id DESC LIMIT 100"

    d = db()
    links = d.execute(sql, args).fetchall()
    counts = {}
    for r in d.execute("SELECT tags FROM links WHERE is_public=1"):
        for t in filter(None, r["tags"].split(",")):
            counts[t] = counts.get(t, 0) + 1
    popular = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:20]
    total = d.execute("SELECT COUNT(*) FROM links WHERE is_public=1").fetchone()[0]
    return render_template("explore.html", links=links, tags=popular, total=total, q=q, tag=tag)


# ---------- личный кабинет ----------
@app.route("/my")
@login_required
def home():
    uid = session["uid"]
    q = request.args.get("q", "").strip()
    col, tag, pinned = request.args.get("col", type=int), request.args.get("tag"), request.args.get("pinned")

    sql = ("SELECT l.*, c.name cname, c.color ccolor FROM links l "
           "LEFT JOIN collections c ON c.id=l.collection_id WHERE l.user_id=?")
    args = [uid]
    if q:
        sql += " AND (lc(l.title) LIKE ? OR lc(l.url) LIKE ? OR lc(l.note) LIKE ?)"
        args += [f"%{q.casefold()}%"] * 3
    if col:
        sql += " AND l.collection_id=?"
        args.append(col)
    if tag:
        sql += " AND ','||l.tags||',' LIKE ?"
        args.append(f"%,{tag},%")
    if pinned:
        sql += " AND l.pinned=1"
    sql += " ORDER BY l.pinned DESC, l.created DESC, l.id DESC"

    d = db()
    links = d.execute(sql, args).fetchall()
    cols = d.execute("SELECT c.*, (SELECT COUNT(*) FROM links WHERE collection_id=c.id) n "
                     "FROM collections c WHERE user_id=? ORDER BY name", (uid,)).fetchall()
    tags = {}
    for r in d.execute("SELECT tags FROM links WHERE user_id=?", (uid,)):
        for t in filter(None, r["tags"].split(",")):
            tags[t] = tags.get(t, 0) + 1
    total = d.execute("SELECT COUNT(*) FROM links WHERE user_id=?", (uid,)).fetchone()[0]
    pins = d.execute("SELECT COUNT(*) FROM links WHERE user_id=? AND pinned=1", (uid,)).fetchone()[0]
    return render_template("home.html", links=links, cols=cols, tags=dict(sorted(tags.items())),
                           total=total, pins=pins, q=q, col=col, tag=tag, pinned=pinned)


# ---------- ссылки ----------
@app.post("/add")
@login_required
def add():
    url = request.form.get("url", "").strip()[:2000]
    if url and not re.match(r"https?://", url, re.I):
        url = "https://" + url
    if not url or not urlparse(url).netloc:
        flash("Введи корректный адрес ссылки.")
        return redirect(url_for("home"))
    title = request.form.get("title", "").strip()[:200] or fetch_title(url) or domain(url)
    tags = ",".join(sorted({t.strip().lower().lstrip("#")
                            for t in request.form.get("tags", "").split(",") if t.strip()}))
    col = request.form.get("collection_id", type=int)
    if col and not db().execute("SELECT 1 FROM collections WHERE id=? AND user_id=?",
                                (col, session["uid"])).fetchone():
        col = None
    is_public = 1 if request.form.get("is_public") else 0
    db().execute("INSERT INTO links(user_id,collection_id,url,title,note,tags,is_public) VALUES(?,?,?,?,?,?,?)",
                 (session["uid"], col, url, title, request.form.get("note", "").strip()[:1000], tags, is_public))
    db().commit()
    flash("Ссылка сохранена." + (" Она появилась в открытой ленте." if is_public else ""))
    return redirect(url_for("home"))


@app.post("/pin/<int:id>")
@login_required
def pin(id):
    db().execute("UPDATE links SET pinned=1-pinned WHERE id=? AND user_id=?", (id, session["uid"]))
    db().commit()
    return redirect(request.referrer or url_for("home"))


@app.post("/public/<int:id>")
@login_required
def toggle_public(id):
    db().execute("UPDATE links SET is_public=1-is_public WHERE id=? AND user_id=?", (id, session["uid"]))
    db().commit()
    return redirect(request.referrer or url_for("home"))


@app.post("/delete/<int:id>")
@login_required
def delete(id):
    db().execute("DELETE FROM links WHERE id=? AND user_id=?", (id, session["uid"]))
    db().commit()
    return redirect(request.referrer or url_for("home"))


# ---------- коллекции ----------
@app.post("/collection")
@login_required
def add_collection():
    name = request.form.get("name", "").strip()[:40]
    color = request.form.get("color", DEFAULT_COLOR)
    if not COLOR_RE.match(color):
        color = DEFAULT_COLOR
    if name:
        db().execute("INSERT INTO collections(user_id,name,color) VALUES(?,?,?)",
                     (session["uid"], name, color))
        db().commit()
    return redirect(url_for("home"))


@app.post("/collection/<int:id>/delete")
@login_required
def del_collection(id):
    db().execute("UPDATE links SET collection_id=NULL WHERE collection_id=? AND user_id=?", (id, session["uid"]))
    db().execute("DELETE FROM collections WHERE id=? AND user_id=?", (id, session["uid"]))
    db().commit()
    return redirect(url_for("home"))


# ---------- экспорт ----------
@app.route("/export")
@login_required
def export():
    rows = db().execute("SELECT url,title,note,tags,pinned,is_public,created FROM links WHERE user_id=?",
                        (session["uid"],)).fetchall()
    return Response(json.dumps([dict(r) for r in rows], ensure_ascii=False, indent=2),
                    mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=linkvault.json"})


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")