from flask import Flask, render_template, request, redirect, url_for, session, g
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash
import os
from functools import wraps

# ---------- تنظیمات اولیه برنامه ----------
app = Flask(__name__)

# برای امنیت این مقدار رو در عمل عوض کن
app.secret_key = "change_this_secret_key"

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "data.db")


# ---------- کار با دیتابیس (SQLite) ----------

def get_db():
    """برقراری اتصال به دیتابیس برای هر درخواست"""
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row  # نتیجه‌ها مثل دیکشنری قابل دسترسی‌اند
    return g.db


@app.teardown_appcontext
def close_db(exception):
    """بستن اتصال دیتابیس بعد از اتمام درخواست"""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """ساخت جدول‌ها اگر وجود نداشته باشند"""
    db = get_db()
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS todos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            done INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (user_id) REFERENCES users (id)
        );
        """
    )
    db.commit()


# در زمان شروع برنامه، داخل app context دیتابیس را آماده می‌کنیم
with app.app_context():
    init_db()


# ---------- دکوراتور لاگین ----------

def login_required(view):
    """اگر کاربر لاگین نکرده بود، به صفحه لاگین بفرست"""
    @wraps(view)
    def wrapped_view(**kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(**kwargs)
    return wrapped_view


# ---------- روت‌ها (صفحات) ----------

@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("todos"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    error = None

    if request.method == "POST":
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")

        if not email or not password:
            error = "ایمیل و رمز عبور را وارد کنید."
        else:
            db = get_db()
            cur = db.execute("SELECT id FROM users WHERE email = ?", (email,))
            existing = cur.fetchone()

            if existing:
                error = "این ایمیل قبلا ثبت شده است."
            else:
                password_hash = generate_password_hash(password)
                db.execute(
                    "INSERT INTO users (email, password_hash) VALUES (?, ?)",
                    (email, password_hash),
                )
                db.commit()
                return redirect(url_for("login"))

    return render_template("register.html", error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None

    if request.method == "POST":
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")

        db = get_db()
        cur = db.execute("SELECT * FROM users WHERE email = ?", (email,))
        user = cur.fetchone()

        if user is None:
            error = "کاربری با این ایمیل پیدا نشد."
        elif not check_password_hash(user["password_hash"], password):
            error = "رمز عبور اشتباه است."
        else:
            session.clear()
            session["user_id"] = user["id"]
            session["email"] = user["email"]
            return redirect(url_for("todos"))

    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/todos")
@login_required
def todos():
    db = get_db()
    cur = db.execute(
        "SELECT id, title, done FROM todos WHERE user_id = ? ORDER BY id DESC",
        (session["user_id"],),
    )
    todos_list = cur.fetchall()

    return render_template(
        "todos.html",
        todos=todos_list,
        email=session.get("email")
    )


@app.route("/todos/add", methods=["POST"])
@login_required
def add_todo():
    title = request.form.get("title", "").strip()
    if title:
        db = get_db()
        db.execute(
            "INSERT INTO todos (user_id, title, done) VALUES (?, ?, 0)",
            (session["user_id"], title),
        )
        db.commit()
    return redirect(url_for("todos"))


@app.route("/todos/<int:todo_id>/done", methods=["POST"])
@login_required
def done_todo(todo_id):
    db = get_db()
    db.execute(
        "UPDATE todos SET done = 1 WHERE id = ? AND user_id = ?",
        (todo_id, session["user_id"]),
    )
    db.commit()
    return redirect(url_for("todos"))


# ---------- اجرای برنامه ----------

if __name__ == "__main__":
    # debug=True فقط برای توسعه است، روی سرور واقعی خاموشش کن
    app.run(debug=True)
