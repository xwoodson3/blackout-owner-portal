import os, sqlite3, secrets, hashlib, hmac
from datetime import datetime, timedelta, timezone
from functools import wraps
from flask import Flask, request, redirect, url_for, session, render_template_string, flash, jsonify, abort
from werkzeug.security import check_password_hash, generate_password_hash
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

SECRET = os.environ.get("BLACKOUT_SECRET_KEY", "")
ADMIN_USER = os.environ.get("BLACKOUT_ADMIN_USERNAME", "Xwoodson3")
ADMIN_PASSWORD = os.environ.get("BLACKOUT_ADMIN_PASSWORD", "")
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
if len(SECRET) < 32 or not ADMIN_PASSWORD:
    raise RuntimeError("Set BLACKOUT_SECRET_KEY (32+ chars) and BLACKOUT_ADMIN_PASSWORD.")
PASSWORD_HASH = generate_password_hash(ADMIN_PASSWORD)

app = Flask(__name__)
app.secret_key = SECRET
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
                  MAX_CONTENT_LENGTH=16384)
limiter = Limiter(get_remote_address, app=app, default_limits=[])

if DATABASE_URL:
    import psycopg
    from psycopg.rows import dict_row
    class PgCompat:
        def __init__(self, conn): self.conn = conn
        def __enter__(self): self.conn.__enter__(); return self
        def __exit__(self, *args): return self.conn.__exit__(*args)
        def execute(self, sql, params=()): return self.conn.execute(sql.replace("?", "%s"), params)
    def db():
        url = DATABASE_URL.replace("postgres://", "postgresql://", 1) if DATABASE_URL.startswith("postgres://") else DATABASE_URL
        return PgCompat(psycopg.connect(url, row_factory=dict_row, connect_timeout=10))
    CREATE = """CREATE TABLE IF NOT EXISTS licenses (
      id BIGSERIAL PRIMARY KEY, key_hash TEXT UNIQUE NOT NULL, key_hint TEXT NOT NULL,
      plan TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT,
      machine_hash TEXT, hardware_locked INTEGER NOT NULL DEFAULT 0,
      revoked INTEGER NOT NULL DEFAULT 0)"""
    CREATE_USERS = """CREATE TABLE IF NOT EXISTS app_users (
      id BIGSERIAL PRIMARY KEY, license_id BIGINT UNIQUE NOT NULL REFERENCES licenses(id),
      username TEXT UNIQUE NOT NULL, email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL, created_at TEXT NOT NULL)"""
else:
    DB_PATH = os.environ.get("BLACKOUT_DB", "blackout.sqlite3")
    def db():
        con = sqlite3.connect(DB_PATH)
        con.row_factory = sqlite3.Row
        return con
    CREATE = """CREATE TABLE IF NOT EXISTS licenses (
      id INTEGER PRIMARY KEY AUTOINCREMENT, key_hash TEXT UNIQUE NOT NULL,
      key_hint TEXT NOT NULL, plan TEXT NOT NULL, created_at TEXT NOT NULL,
      expires_at TEXT, machine_hash TEXT, hardware_locked INTEGER NOT NULL DEFAULT 0,
      revoked INTEGER NOT NULL DEFAULT 0)"""
    CREATE_USERS = """CREATE TABLE IF NOT EXISTS app_users (
      id INTEGER PRIMARY KEY AUTOINCREMENT, license_id INTEGER UNIQUE NOT NULL REFERENCES licenses(id),
      username TEXT UNIQUE NOT NULL, email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL, created_at TEXT NOT NULL)"""

def init_db():
    with db() as con:
        con.execute(CREATE)
        con.execute(CREATE_USERS)

def now():
    return datetime.now(timezone.utc)

def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()

def token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]

@app.context_processor
def inject():
    return {"csrf_token": token}

@app.before_request
def csrf_check():
    if request.method == "POST" and not (request.endpoint or "").startswith("api_"):
        expected = session.get("csrf", "")
        supplied = request.form.get("csrf_token", "")
        if not expected or not supplied or not hmac.compare_digest(expected, supplied):
            abort(400, "Invalid security token. Refresh and try again.")

def owner(fn):
    @wraps(fn)
    def wrapped(*a, **kw):
        if not session.get("owner"):
            return redirect(url_for("login"))
        return fn(*a, **kw)
    return wrapped

PAGE = """<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>BLACKOUT Admin</title><style>
:root{color-scheme:dark}*{box-sizing:border-box}body{margin:0;background:#0b0b0d;color:#f5f5f5;font:15px system-ui}
header{padding:20px 5vw;border-bottom:1px solid #29292e;font-weight:900;letter-spacing:3px}b,.red{color:#ef3434}
main{max-width:1100px;margin:30px auto;padding:0 16px}.panel,.stat{background:#151519;border:1px solid #29292e;border-radius:14px;padding:18px;margin:12px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}.stat strong{font-size:26px;display:block}
input,select,button{width:100%;padding:11px;margin:6px 0;border:1px solid #3a3a42;border-radius:8px;background:#0d0d10;color:white}
button{background:#e93636;border:0;font-weight:800;cursor:pointer}table{width:100%;border-collapse:collapse;font-size:13px}
td,th{text-align:left;padding:10px;border-bottom:1px solid #29292e}.muted{color:#999;font-size:13px}
.notice{background:#241315;padding:12px;border-radius:8px;margin:10px 0}.inline{display:inline-block}.inline button{width:auto;padding:7px}
@media(max-width:650px){table{display:block;overflow:auto;white-space:nowrap}}
</style></head><body><header>BLACKOUT <b>ADMIN</b></header>
{% if page == 'login' %}<main class="panel" style="max-width:390px;margin:10vh auto"><h2>Owner login</h2>
{% for m in get_flashed_messages() %}<div class="notice">{{m}}</div>{% endfor %}
<form method="post"><input type="hidden" name="csrf_token" value="{{csrf_token()}}">
<label>Username</label><input name="username" autocomplete="username" required>
<label>Password</label><input name="password" type="password" autocomplete="current-password" required><button>Sign in</button></form></main>
{% else %}<main><h2>License dashboard</h2><p class="muted">Manage subscriptions and device activations.</p>
{% for m in get_flashed_messages() %}<div class="notice">{{m}}</div>{% endfor %}
<div class="grid">{% for label,value in stats.items() %}<div class="stat"><strong>{{value}}</strong><span class="muted">{{label}}</span></div>{% endfor %}</div>
<section class="panel"><h3>Generate a license</h3><form method="post" action="{{url_for('create_key')}}">
<input type="hidden" name="csrf_token" value="{{csrf_token()}}"><select name="plan">
<option value="day">Day — 24 hours</option><option value="week">Week — 7 days</option>
<option value="month">Month — 30 days</option><option value="lifetime">Lifetime</option></select><button>Create key</button></form>
{% if new_key %}<div class="notice">Copy this key now; shown once: <b>{{new_key}}</b></div>{% endif %}</section>
<section class="panel"><h3>Keys</h3><table><tr><th>Key</th><th>Plan</th><th>Status</th><th>Device</th><th>Expires</th><th>Actions</th></tr>
{% for k in keys %}<tr><td>{{k.key_hint}}••••</td><td>{{k.plan}}</td>
<td>{% if k.revoked %}Revoked{% elif k.expires_at and k.expires_at <= stamp %}Expired{% else %}Valid{% endif %}</td>
<td>{{'Locked' if k.hardware_locked else 'Unlocked'}}</td><td>{{k.expires_at or 'Never'}}</td><td>
<form class="inline" method="post" action="{{url_for('toggle_lock',lid=k.id)}}"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><button>{{'Unlock & clear PC' if k.hardware_locked else 'Lock PC'}}</button></form>
<form class="inline" method="post" action="{{url_for('revoke',lid=k.id)}}"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><button>Revoke</button></form>
</td></tr>{% else %}<tr><td colspan="6">No keys yet.</td></tr>{% endfor %}</table></section>
<form method="post" action="{{url_for('logout')}}"><input type="hidden" name="csrf_token" value="{{csrf_token()}}"><button>Sign out</button></form></main>{% endif %}</body></html>"""

@app.get("/")
def home():
    if not session.get("owner"): return redirect(url_for("login"))
    with db() as con: rows = con.execute("SELECT * FROM licenses ORDER BY id DESC").fetchall()
    stamp = now().isoformat()
    stats = {"Total keys":len(rows),"Valid keys":sum(not r["revoked"] and not (r["expires_at"] and r["expires_at"] <= stamp) for r in rows),
             "Hardware locked":sum(bool(r["hardware_locked"]) for r in rows),
             "Expired":sum(bool(r["expires_at"] and r["expires_at"] <= stamp) for r in rows)}
    return render_template_string(PAGE,page="home",keys=rows,stats=stats,stamp=stamp,new_key=session.pop("new_key",None))

@app.route("/login",methods=["GET","POST"])
@limiter.limit("5 per minute",methods=["POST"])
def login():
    if request.method == "POST":
        u,p = request.form.get("username",""),request.form.get("password","")
        if hmac.compare_digest(u,ADMIN_USER) and check_password_hash(PASSWORD_HASH,p):
            session.clear(); session["owner"]=True; session["csrf"]=secrets.token_urlsafe(32)
            return redirect(url_for("home"))
        flash("Invalid login.")
    return render_template_string(PAGE,page="login")

@app.post("/logout")
@owner
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.post("/keys")
@owner
def create_key():
    plan=request.form.get("plan")
    durations={"day":timedelta(days=1),"week":timedelta(days=7),"month":timedelta(days=30),"lifetime":None}
    if plan not in durations: abort(400)
    raw="BLK-"+"-".join(secrets.token_hex(3).upper() for _ in range(3))
    expiry=(now()+durations[plan]).isoformat() if durations[plan] else None
    with db() as con:
        con.execute("INSERT INTO licenses(key_hash,key_hint,plan,created_at,expires_at) VALUES(?,?,?,?,?)",
                    (digest(raw),raw[:8],plan,now().isoformat(),expiry))
    session["new_key"]=raw
    return redirect(url_for("home"))

@app.post("/keys/<int:lid>/lock")
@owner
def toggle_lock(lid):
    with db() as con:
        row=con.execute("SELECT hardware_locked FROM licenses WHERE id=?",(lid,)).fetchone()
        if row:
            if row["hardware_locked"]: con.execute("UPDATE licenses SET hardware_locked=0,machine_hash=NULL WHERE id=?",(lid,))
            else: con.execute("UPDATE licenses SET hardware_locked=1 WHERE id=?",(lid,))
    return redirect(url_for("home"))

@app.post("/keys/<int:lid>/revoke")
@owner
def revoke(lid):
    with db() as con: con.execute("UPDATE licenses SET revoked=1 WHERE id=?",(lid,))
    return redirect(url_for("home"))

@app.post("/api/license/verify")
@limiter.limit("60 per minute")
def verify():
    data=request.get_json(silent=True) or {}
    key,machine=data.get("key",""),data.get("machine_id","")
    if not isinstance(key,str) or not isinstance(machine,str) or not key or not machine or len(key)>128 or len(machine)>512:
        return jsonify(valid=False,error="key and machine_id required"),400
    with db() as con:
        row=con.execute("SELECT * FROM licenses WHERE key_hash=?",(digest(key),)).fetchone()
        if not row or row["revoked"]: return jsonify(valid=False,error="invalid_or_revoked")
        if row["expires_at"] and row["expires_at"]<=now().isoformat(): return jsonify(valid=False,error="expired")
        mh=digest(machine)
        if row["machine_hash"] and row["machine_hash"]!=mh: return jsonify(valid=False,error="bound_to_another_pc")
        if row["hardware_locked"] and not row["machine_hash"]: return jsonify(valid=False,error="hardware_lock_pending_admin")
        if not row["machine_hash"]: con.execute("UPDATE licenses SET machine_hash=?,hardware_locked=1 WHERE id=?",(mh,row["id"]))
    return jsonify(valid=True,plan=row["plan"],expires_at=row["expires_at"])


@app.post("/api/account/register")
@limiter.limit("5 per minute")
def api_account_register():
    data=request.get_json(silent=True) or {}
    username=data.get("username","")
    email=data.get("email","")
    password=data.get("password","")
    key=data.get("key","")
    machine=data.get("machine_id","")
    if not all(isinstance(v,str) for v in (username,email,password,key,machine)):
        return jsonify(valid=False,error="invalid_fields"),400
    username, email, key, machine = username.strip(), email.strip().lower(), key.strip(), machine.strip()
    if not (3 <= len(username) <= 32 and len(email) <= 254 and "@" in email and 10 <= len(password) <= 256 and 1 <= len(key) <= 128 and 1 <= len(machine) <= 512):
        return jsonify(valid=False,error="check_username_email_password_key_and_device"),400
    with db() as con:
        lic=con.execute("SELECT * FROM licenses WHERE key_hash=?",(digest(key),)).fetchone()
        if not lic or lic["revoked"]: return jsonify(valid=False,error="invalid_or_revoked_key"),403
        if lic["expires_at"] and lic["expires_at"]<=now().isoformat(): return jsonify(valid=False,error="license_expired"),403
        if lic["machine_hash"] and lic["machine_hash"]!=digest(machine): return jsonify(valid=False,error="license_bound_to_another_pc"),403
        if lic["hardware_locked"] and not lic["machine_hash"]: return jsonify(valid=False,error="hardware_lock_pending_admin"),403
        if con.execute("SELECT id FROM app_users WHERE license_id=?",(lic["id"],)).fetchone():
            return jsonify(valid=False,error="license_already_registered"),409
        if con.execute("SELECT id FROM app_users WHERE lower(username)=lower(?) OR lower(email)=lower(?)",(username,email)).fetchone():
            return jsonify(valid=False,error="username_or_email_taken"),409
        con.execute("INSERT INTO app_users(license_id,username,email,password_hash,created_at) VALUES(?,?,?,?,?)",
                    (lic["id"],username,email,generate_password_hash(password),now().isoformat()))
        if not lic["machine_hash"]:
            con.execute("UPDATE licenses SET machine_hash=?,hardware_locked=1 WHERE id=?",(digest(machine),lic["id"]))
    return jsonify(valid=True,message="account_created")

@app.post("/api/account/login")
@limiter.limit("8 per minute")
def api_account_login():
    data=request.get_json(silent=True) or {}
    identity=data.get("identity","")
    password=data.get("password","")
    machine=data.get("machine_id","")
    if not all(isinstance(v,str) for v in (identity,password,machine)):
        return jsonify(valid=False,error="identity_password_and_machine_id_required"),400
    identity, machine = identity.strip(), machine.strip()
    if not identity or not password or not machine or len(identity)>254 or len(password)>256 or len(machine)>512:
        return jsonify(valid=False,error="identity_password_and_machine_id_required"),400
    with db() as con:
        user=con.execute("SELECT * FROM app_users WHERE lower(username)=lower(?) OR lower(email)=lower(?)",(identity,identity)).fetchone()
        if not user or not check_password_hash(user["password_hash"],password):
            return jsonify(valid=False,error="invalid_login"),401
        lic=con.execute("SELECT * FROM licenses WHERE id=?",(user["license_id"],)).fetchone()
        if not lic or lic["revoked"]: return jsonify(valid=False,error="license_revoked"),403
        if lic["expires_at"] and lic["expires_at"]<=now().isoformat(): return jsonify(valid=False,error="license_expired"),403
        if not lic["machine_hash"] or lic["machine_hash"]!=digest(machine):
            return jsonify(valid=False,error="license_bound_to_another_pc"),403
    return jsonify(valid=True,username=user["username"],plan=lic["plan"],expires_at=lic["expires_at"])

@app.get("/health")
def health(): return jsonify(status="ok")

init_db()
if __name__=="__main__": app.run(host="0.0.0.0",port=int(os.environ.get("PORT","5000")))
