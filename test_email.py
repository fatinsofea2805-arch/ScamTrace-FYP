"""Check the ScamTrace reset-email setup.

Run in the project folder (the one with app.py):
    python test_email.py your-personal-email@gmail.com
"""
import smtplib
import sqlite3
import ssl
import sys
import tomllib
from email.message import EmailMessage
from pathlib import Path

ROOT = Path(__file__).parent
to = sys.argv[1].strip().lower() if len(sys.argv) > 1 else input("Emel penerima (emel peribadi awak): ").strip().lower()

print("\n1) Semak fail src/auth.py ...")
auth_file = ROOT / "src" / "auth.py"
if not auth_file.is_file():
    print("   X Tiada src/auth.py. Letak fail auth.py baru dalam folder src.")
elif "request_password_reset" not in auth_file.read_text(encoding="utf-8"):
    print("   X src/auth.py masih versi LAMA. Gantikan dengan auth.py baru.")
else:
    print("   OK - auth.py versi baru.")

print("\n2) Semak akaun dalam database ...")
db = ROOT / "scamtrace_users.db"
if not db.is_file():
    print("   X Belum ada database. Jalankan app dan DAFTAR akaun dulu.")
else:
    with sqlite3.connect(db) as con:
        row = con.execute("SELECT name FROM users WHERE email = ?", (to,)).fetchone()
    if row:
        print(f"   OK - {to} berdaftar (nama: {row[0]}).")
    else:
        print(f"   X {to} BELUM berdaftar. Daftar akaun dengan emel ini dulu (butang + di halaman Login).")

print("\n3) Semak .streamlit/secrets.toml ...")
secrets = ROOT / ".streamlit" / "secrets.toml"
if not secrets.is_file():
    print("   X Tiada .streamlit/secrets.toml (atau namanya secrets.toml.txt).")
    sys.exit()
try:
    cfg = tomllib.loads(secrets.read_text(encoding="utf-8")).get("smtp", {})
except tomllib.TOMLDecodeError as e:
    print(f"   X Format fail salah: {e}")
    sys.exit()
if not cfg.get("email") or not cfg.get("app_password"):
    print("   X Bahagian [smtp] tiada email atau app_password.")
    sys.exit()
print(f"   OK - pengirim: {cfg['email']}")

print(f"\n4) Cuba hantar emel ujian ke {to} ...")
msg = EmailMessage()
msg["Subject"] = "ScamTrace test email"
msg["From"] = f"ScamTrace <{cfg['email']}>"
msg["To"] = to
msg.set_content("Jika anda terima emel ini, tetapan emel ScamTrace berfungsi.")
host, port = cfg.get("host", "smtp.gmail.com"), int(cfg.get("port", 465))
print(f"   (guna {host} port {port}, tunggu sehingga 20 saat)")
try:
    if port == 465:
        s = smtplib.SMTP_SSL(host, port, context=ssl.create_default_context(), timeout=20)
    else:
        s = smtplib.SMTP(host, port, timeout=20)
        s.starttls(context=ssl.create_default_context())
    with s:
        s.login(cfg["email"], cfg["app_password"])
        s.send_message(msg)
    print("   OK - emel dihantar! Semak inbox dan folder Spam.")
except smtplib.SMTPAuthenticationError:
    print("   X Gmail tolak log masuk. App Password salah, atau emel pengirim salah eja.")
except (OSError, smtplib.SMTPException) as e:
    print(f"   X Gagal hantar: {e}")
    print("     Rangkaian mungkin sekat port ini. Cuba tambah  port = 587  dalam secrets.toml,")
    print("     atau guna hotspot telefon, kemudian jalankan semula.")