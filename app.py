import os
import sqlite3
import zipfile
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, send_file, session, flash
from flask_wtf import FlaskForm, CSRFProtect
from wtforms import StringField, PasswordField
from wtforms.validators import DataRequired, EqualTo
from werkzeug.security import generate_password_hash, check_password_hash
from pdfrw import PdfReader, PdfWriter, PdfDict, PdfString, PdfObject

# ================== ПУТИ ==================
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
STORAGE_DIR = os.path.join(BASE_DIR, "storage")
PDF_DIR = os.path.join(STORAGE_DIR, "pdfs")
DB_PATH = os.path.join(STORAGE_DIR, "forms.db")
os.makedirs(PDF_DIR, exist_ok=True)

# ================== FLASK ==================
app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "dev_super_secret_key")
csrf = CSRFProtect(app)

# ================== PDF ==================
PDF_TEMPLATE = os.path.join(BASE_DIR, "templates", "sample_pdf", "template.pdf")
FIELD_MAP = {
    "untitled1": "PIB",
    "untitled3": "NAZIV",
    "untitled4": "ADRESA",
    "untitled6": "TELEFON",
    "untitled5": "MESTO",
    "untitled2": "JMBG",
    "untitled7": "BROJ_PASOSA",
    "untitled8": "PREZIME_IME",
}

# ================== БАЗА ==================
def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
        CREATE TABLE IF NOT EXISTS forms (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            pib TEXT,
            naziv TEXT,
            adresa TEXT,
            telefon TEXT,
            mesto TEXT,
            jmbg TEXT,
            broj_pasosa TEXT,
            prezime_ime TEXT,
            pdf_path TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
        """)
        conn.execute("""
        CREATE TABLE IF NOT EXISTS admins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password_hash TEXT
        )
        """)
        cur = conn.execute("SELECT COUNT(*) FROM admins")
        if cur.fetchone()[0] == 0:
            conn.execute(
                "INSERT INTO admins (username, password_hash) VALUES (?, ?)",
                ("admin", generate_password_hash("admin123"))
            )

# ================== PDF ==================
def fill_pdf(data, form_id):
    reader = PdfReader(PDF_TEMPLATE)

    # NeedAppearances для видимого текста
    if not reader.Root.AcroForm:
        reader.Root.AcroForm = PdfDict(NeedAppearances=PdfObject('true'))
    else:
        reader.Root.AcroForm.update(PdfDict(NeedAppearances=PdfObject('true')))

    if reader.Root.AcroForm.Fields:
        for field in reader.Root.AcroForm.Fields:
            key = field.T
            if key:
                key_str = key[1:-1] if key.startswith('(') and key.endswith(')') else str(key)
                if key_str in FIELD_MAP:
                    value = data.get(FIELD_MAP[key_str], "")
                    field.V = PdfString.encode(value)
                    field.AP = None

    output_path = os.path.join(PDF_DIR, f"form_{form_id}.pdf")
    PdfWriter().write(output_path, reader)
    return output_path

# ================== ФОРМЫ ==================
@app.route("/")
def index():
    return render_template("form.html")

@app.route("/submit", methods=["POST"])
def submit():
    form_data = request.form.to_dict()
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute("""
            INSERT INTO forms (
                pib, naziv, adresa, telefon, mesto,
                jmbg, broj_pasosa, prezime_ime
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            form_data.get("PIB"), form_data.get("NAZIV"),
            form_data.get("ADRESA"), form_data.get("TELEFON"),
            form_data.get("MESTO"), form_data.get("JMBG"),
            form_data.get("BROJ_PASOSA"), form_data.get("PREZIME_IME")
        ))
        form_id = cur.lastrowid
    pdf_path = fill_pdf(form_data, form_id)
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("UPDATE forms SET pdf_path = ? WHERE id = ?", (pdf_path, form_id))
    return redirect(url_for("thanks"))

@app.route("/thanks")
def thanks():
    return render_template("thanks.html")

# ================== АДМИН ==================
class LoginForm(FlaskForm):
    username = StringField(validators=[DataRequired()])
    password = PasswordField(validators=[DataRequired()])

class ChangeCredentialsForm(FlaskForm):
    username = StringField("Новый логин", validators=[DataRequired()])
    password = PasswordField("Новый пароль", validators=[DataRequired()])
    confirm_password = PasswordField(
        "Подтвердите пароль",
        validators=[DataRequired(), EqualTo("password", message="Пароли должны совпадать")]
    )

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("admin_id"):
            return redirect(url_for("admin_login"))
        return fn(*args, **kwargs)
    return wrapper

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    form = LoginForm()
    if form.validate_on_submit():
        with sqlite3.connect(DB_PATH) as conn:
            row = conn.execute(
                "SELECT id, password_hash FROM admins WHERE username = ?",
                (form.username.data,)
            ).fetchone()
        if row and check_password_hash(row[1], form.password.data):
            session["admin_id"] = row[0]
            return redirect(url_for("admin"))
        flash("Неверный логин или пароль")
    return render_template("admin_login.html", form=form)

@app.route("/admin/logout")
def admin_logout():
    session.clear()
    return redirect(url_for("admin_login"))

@app.route("/admin")
@admin_required
def admin():
    with sqlite3.connect(DB_PATH) as conn:
        rows = conn.execute("""
            SELECT id, pib, naziv, pdf_path, created_at
            FROM forms
            ORDER BY created_at DESC
        """).fetchall()
    return render_template("admin.html", rows=rows)

@app.route("/admin/pdf/<int:form_id>")
@admin_required
def admin_pdf(form_id):
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute("SELECT pdf_path FROM forms WHERE id = ?", (form_id,)).fetchone()
    if not row or not os.path.exists(row[0]):
        return "Файл не найден", 404
    return send_file(row[0], as_attachment=True)

@app.route("/admin/delete/<int:form_id>", methods=["POST"])
@admin_required
def admin_delete(form_id):
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute("SELECT pdf_path FROM forms WHERE id = ?", (form_id,)).fetchone()
        if row and row[0]:
            try:
                if os.path.exists(row[0]):
                    os.remove(row[0])
            except Exception as e:
                flash(f"Ошибка удаления файла: {e}")
        conn.execute("DELETE FROM forms WHERE id = ?", (form_id,))
    flash("Форма и PDF удалены")
    return redirect(url_for("admin"))

@app.route("/admin/download_all")
@admin_required
def download_all():
    zip_path = os.path.join(STORAGE_DIR, "all_forms.zip")
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        for f in os.listdir(PDF_DIR):
            if f.endswith(".pdf"):
                z.write(os.path.join(PDF_DIR, f), arcname=f)
    return send_file(zip_path, as_attachment=True)

@app.route("/admin/change_credentials", methods=["GET", "POST"])
@admin_required
def admin_change_credentials():
    form = ChangeCredentialsForm()
    if form.validate_on_submit():
        new_username = form.username.data
        new_password_hash = generate_password_hash(form.password.data)
        with sqlite3.connect(DB_PATH) as conn:
            admin_id = session["admin_id"]
            conn.execute(
                "UPDATE admins SET username = ?, password_hash = ? WHERE id = ?",
                (new_username, new_password_hash, admin_id)
            )
        flash("Логин и пароль успешно изменены. Войдите снова.")
        session.clear()
        return redirect(url_for("admin_login"))
    return render_template("admin_change_credentials.html", form=form)

# ================== RUN ==================
if __name__ == "__main__":
    init_db()
    app.run()
