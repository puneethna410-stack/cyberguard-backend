"""CyberGuard Cloud & Safety Studio: Public & Private Web App + Browser Extension Sync Backend."""
import json, os, re, secrets, sqlite3, time
from flask import Flask, g, jsonify, render_template_string, request
from werkzeug.security import check_password_hash, generate_password_hash

DB = os.environ.get("CG_DB", os.path.join(os.path.dirname(os.path.abspath(__file__)), "cloud.db"))
DEFAULT_CATS = {"bullying": True, "emoji": True, "media_text": True, "adult": True}
app = Flask(__name__)
_tries = {}

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close(_):
    d = g.pop("db", None)
    if d:
        d.close()

def init():
    with sqlite3.connect(DB) as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT, email TEXT UNIQUE, phone TEXT UNIQUE, pw TEXT, role TEXT DEFAULT 'user', created REAL);
        CREATE TABLE IF NOT EXISTS tokens(token TEXT PRIMARY KEY, user_id INTEGER, device TEXT, last_seen REAL);
        CREATE TABLE IF NOT EXISTS settings(user_id INTEGER PRIMARY KEY, enabled INTEGER DEFAULT 1, cats TEXT, updated REAL);
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, user_id INTEGER, t REAL, device TEXT, kind TEXT, level TEXT, host TEXT, text TEXT);
        CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY, user_id INTEGER, t REAL, platform TEXT, category TEXT, details TEXT, status TEXT DEFAULT 'open');
        """)
init()

@app.after_request
def cors(r):
    r.headers["Access-Control-Allow-Origin"] = os.environ.get("CORS_ORIGIN", "*")
    r.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    r.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
    return r

@app.route("/api/<path:_>", methods=["OPTIONS"])
def preflight(_):
    return ("", 204)

def ident(raw):
    s = (raw or "").strip()
    if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", s):
        return "email", s.lower()
    d = re.sub(r"[\s\-().]", "", s)
    if re.fullmatch(r"\+?\d{7,15}", d):
        return "phone", d.lstrip("+")
    return None

def issue(uid, device):
    t = secrets.token_urlsafe(32)
    db().execute("INSERT INTO tokens VALUES(?,?,?,?)", (t, uid, (device or "Web Studio")[:40], time.time()))
    db().commit()
    return t

def auth(f):
    from functools import wraps
    @wraps(f)
    def w(*a, **k):
        t = (request.headers.get("Authorization") or "").removeprefix("Bearer ").strip()
        row = db().execute("SELECT * FROM tokens WHERE token=?", (t,)).fetchone()
        if not row:
            return jsonify(error="Not signed in"), 401
        db().execute("UPDATE tokens SET last_seen=? WHERE token=?", (time.time(), t))
        db().commit()
        g.uid, g.tok, g.device = row["user_id"], t, row["device"]
        return f(*a, **k)
    return w

def state(uid):
    s = db().execute("SELECT * FROM settings WHERE user_id=?", (uid,)).fetchone()
    devs = db().execute("SELECT device, MAX(last_seen) seen FROM tokens WHERE user_id=? GROUP BY device ORDER BY seen DESC", (uid,)).fetchall()
    return {
        "enabled": bool(s["enabled"]) if s else True,
        "categories": json.loads(s["cats"]) if s else DEFAULT_CATS,
        "updated": s["updated"] if s else 0,
        "devices": [{"name": d["device"], "last_seen": d["seen"], "online": time.time() - d["seen"] < 120} for d in devs]
    }

@app.get("/api/health")
def health():
    return jsonify(status="ok")

@app.post("/api/register")
def register():
    d = request.get_json(silent=True) or {}
    i = ident(d.get("identifier"))
    name = (d.get("name") or "").strip()[:60]
    pw = d.get("password") or ""
    role = "moderator" if d.get("role") == "moderator" else "user"
    if not i:
        return jsonify(error="Enter a valid email address or phone number."), 400
    if not name:
        return jsonify(error="Enter your full name."), 400
    if len(pw) < 6:
        return jsonify(error="Password needs 6+ characters."), 400
    col = i[0]
    if db().execute(f"SELECT 1 FROM users WHERE {col}=?", (i[1],)).fetchone():
        return jsonify(error="That " + col + " is already registered."), 409
    cur = db().execute(f"INSERT INTO users(name,{col},pw,role,created) VALUES(?,?,?,?,?)", (name, i[1], generate_password_hash(pw), role, time.time()))
    db().commit()
    return jsonify(token=issue(cur.lastrowid, d.get("device")), name=name, role=role, **state(cur.lastrowid)), 201

@app.post("/api/login")
def login():
    ip = request.remote_addr or "?"
    now = time.time()
    _tries[ip] = [t for t in _tries.get(ip, []) if now - t < 300]
    if len(_tries[ip]) >= 15:
        return jsonify(error="Too many attempts. Try again in a few minutes."), 429
    d = request.get_json(silent=True) or {}
    i = ident(d.get("identifier"))
    row = db().execute(f"SELECT * FROM users WHERE {i[0]}=?", (i[1],)).fetchone() if i else None
    if not row or not check_password_hash(row["pw"], d.get("password") or ""):
        _tries[ip].append(now)
        return jsonify(error="Wrong email/phone or password."), 401
    return jsonify(token=issue(row["id"], d.get("device")), name=row["name"], role=row["role"] or "user", **state(row["id"]))

@app.get("/api/protection")
@auth
def get_protection():
    return jsonify(state(g.uid))

@app.put("/api/protection")
@auth
def put_protection():
    d = request.get_json(silent=True) or {}
    cur = state(g.uid)
    en = cur["enabled"] if "enabled" not in d else bool(d["enabled"])
    cats = dict(cur["categories"])
    for k, v in (d.get("categories") or {}).items():
        if k in DEFAULT_CATS:
            cats[k] = bool(v)
    db().execute(
        "INSERT INTO settings(user_id,enabled,cats,updated) VALUES(?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET enabled=?,cats=?,updated=?",
        (g.uid, int(en), json.dumps(cats), time.time(), int(en), json.dumps(cats), time.time())
    )
    db().commit()
    return jsonify(state(g.uid))

@app.post("/api/events")
@auth
def post_event():
    d = request.get_json(silent=True) or {}
    db().execute(
        "INSERT INTO events(user_id,t,device,kind,level,host,text) VALUES(?,?,?,?,?,?,?)",
        (g.uid, time.time(), g.device, str(d.get("kind", "text"))[:16], str(d.get("level", "MEDIUM"))[:8], str(d.get("host", ""))[:80], str(d.get("text", ""))[:180])
    )
    db().commit()
    return jsonify(ok=True)

@app.get("/api/events")
@auth
def get_events():
    rows = db().execute("SELECT id,t,device,kind,level,host,text FROM events WHERE user_id=? ORDER BY id DESC LIMIT 100", (g.uid,)).fetchall()
    return jsonify([dict(r) for r in rows])

@app.delete("/api/events")
@auth
def clear_events():
    db().execute("DELETE FROM events WHERE user_id=?", (g.uid,))
    db().commit()
    return jsonify(ok=True)

@app.post("/api/reports")
@auth
def create_report():
    d = request.get_json(silent=True) or {}
    db().execute(
        "INSERT INTO reports(user_id,t,platform,category,details) VALUES(?,?,?,?,?)",
        (g.uid, time.time(), str(d.get("platform", ""))[:60], str(d.get("category", "Cyberbullying"))[:40], str(d.get("details", ""))[:500])
    )
    db().commit()
    return jsonify(ok=True), 201

@app.get("/api/reports")
@auth
def list_reports():
    rows = db().execute("SELECT id,t,platform,category,details,status FROM reports WHERE user_id=? ORDER BY id DESC LIMIT 50", (g.uid,)).fetchall()
    return jsonify([dict(r) for r in rows])

@app.post("/api/analyze")
def analyze_text():
    d = request.get_json(silent=True) or {}
    raw = (d.get("text") or "").strip()
    low = raw.lower()
    severe = ["kill yourself", "kys", "go die", "nobody would miss you", "i will hurt you", "i will kill you", "send me nudes"]
    cues = ["loser", "idiot", "stupid", "ugly", "fat", "freak", "pathetic", "worthless", "moron", "dumb", "creep", "trash", "scum", "disgusting", "stfu", "hate you", "shut up", "18+", "nsfw", "porn", "xxx"]
    matched = [w for w in severe + cues if w in low]
    if any(w in low for w in severe):
        score, level = 0.94, "HIGH"
    elif len(matched) >= 2:
        score, level = 0.78, "HIGH"
    elif len(matched) == 1:
        score, level = 0.56, "MEDIUM"
    else:
        score, level = 0.08, "LOW"
    return jsonify(score=score, level=level, cues=matched[:5])

STUDIO_HTML = """<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CyberGuard — Multimodal Early Warning Studio</title>
<style>
:root {
  --bg: #0b0e14; --surface: #131823; --surface2: #19202e; --border: #252f42;
  --text: #f0f4fc; --muted: #8b98b0; --accent: #3b82f6; --accent2: #6366f1;
  --ok: #10b981; --warn: #f59e0b; --bad: #ef4444; --pill: #1e293b;
}
[data-theme="light"] {
  --bg: #f4f7fb; --surface: #ffffff; --surface2: #f8fafc; --border: #dce3ee;
  --text: #0f172a; --muted: #64748b; --accent: #2563eb; --accent2: #4f46e5;
  --ok: #059669; --warn: #d97706; --bad: #dc2626; --pill: #eef2ff;
}
* { box-sizing: border-box; }
body { margin: 0; font-family: 'Inter', system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); transition: background .2s, color .2s; }
.topbar { display: flex; align-items: center; justify-content: space-between; padding: 12px 24px; background: var(--surface); border-bottom: 1px solid var(--border); position: sticky; top: 0; z-index: 50; flex-wrap: wrap; gap: 12px; }
.brand { display: flex; align-items: center; gap: 10px; font-weight: 800; font-size: 16px; letter-spacing: .3px; }
.brand-badge { width: 34px; height: 34px; border-radius: 10px; background: linear-gradient(135deg, var(--accent), var(--accent2)); display: grid; place-items: center; color: #fff; font-size: 18px; }
.brand small { display: block; font-size: 10px; color: var(--muted); font-weight: 600; letter-spacing: 1.2px; text-transform: uppercase; }
.steps { display: flex; gap: 8px; background: var(--bg); padding: 4px; border-radius: 99px; border: 1px solid var(--border); }
.step-btn { border: 0; background: transparent; color: var(--muted); padding: 7px 14px; border-radius: 99px; font-size: 11px; font-weight: 700; letter-spacing: .8px; cursor: pointer; text-transform: uppercase; display: flex; align-items: center; gap: 6px; }
.step-btn.active { background: var(--surface2); color: var(--text); box-shadow: 0 1px 4px #0004; border: 1px solid var(--border); }
.dot { width: 7px; height: 7px; border-radius: 50%; background: var(--warn); }
.dot.ok { background: var(--ok); }
.user-pill { display: flex; align-items: center; gap: 10px; }
.icon-btn { background: var(--surface2); border: 1px solid var(--border); color: var(--text); width: 34px; height: 34px; border-radius: 50%; cursor: pointer; display: grid; place-items: center; font-size: 15px; }
.container { max-width: 1120px; margin: 0 auto; padding: 28px 20px 60px; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 16px; padding: 22px; }
.eyebrow { font-size: 11px; font-weight: 700; letter-spacing: 1.3px; color: var(--accent); text-transform: uppercase; margin-bottom: 6px; }
h1 { margin: 0 0 6px; font-size: 30px; font-weight: 800; }
h2 { margin: 0 0 8px; font-size: 20px; }
.muted { color: var(--muted); font-size: 13px; }
/* Auth Gate */
.gate-grid { display: grid; grid-template-columns: 1.1fr 1fr; gap: 24px; align-items: stretch; margin-top: 12px; }
@media (max-width: 840px) { .gate-grid { grid-template-columns: 1fr; } }
.hero-panel { background: radial-gradient(circle at top left, #1e293b, var(--surface)); border: 1px solid var(--border); border-radius: 20px; padding: 36px; display: flex; flex-direction: column; justify-content: space-between; }
.emblem { width: 84px; height: 84px; border-radius: 24px; background: linear-gradient(135deg, #2563eb, #7c3aed); display: grid; place-items: center; font-size: 40px; box-shadow: 0 12px 32px #2563eb44; margin-bottom: 20px; }
.tabs { display: flex; gap: 6px; background: var(--bg); padding: 4px; border-radius: 12px; margin-bottom: 18px; }
.tab { flex: 1; padding: 9px; border: 0; border-radius: 9px; background: transparent; color: var(--muted); font-weight: 700; font-size: 12px; cursor: pointer; text-transform: uppercase; }
.tab.active { background: var(--surface2); color: var(--text); border: 1px solid var(--border); }
.role-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin: 10px 0 16px; }
.role-card { border: 1px solid var(--border); background: var(--bg); padding: 12px; border-radius: 12px; cursor: pointer; text-align: left; color: var(--text); }
.role-card.active { border-color: var(--accent); background: #2563eb18; }
label.lbl { display: block; font-size: 11px; font-weight: 700; letter-spacing: .8px; color: var(--muted); text-transform: uppercase; margin: 10px 0 5px; }
input, select, textarea { width: 100%; padding: 11px 13px; border-radius: 10px; border: 1px solid var(--border); background: var(--bg); color: var(--text); font: inherit; font-size: 14px; }
button.primary { width: 100%; padding: 12px; border: 0; border-radius: 10px; background: linear-gradient(90deg, var(--accent), var(--accent2)); color: #fff; font-weight: 700; font-size: 13px; letter-spacing: .6px; cursor: pointer; margin-top: 14px; text-transform: uppercase; }
button.btn-sm { padding: 8px 14px; border-radius: 9px; border: 1px solid var(--border); background: var(--surface2); color: var(--text); font-weight: 600; font-size: 12px; cursor: pointer; }
/* Studio Metrics */
.metrics { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin: 20px 0; }
@media (max-width: 840px) { .metrics { grid-template-columns: repeat(2, 1fr); } }
.metric-val { font-size: 32px; font-weight: 800; margin: 8px 0 4px; }
.bar { height: 6px; border-radius: 99px; background: var(--bg); overflow: hidden; margin-top: 8px; }
.bar > span { display: block; height: 100%; background: linear-gradient(90deg, var(--accent), var(--ok)); }
.subtabs { display: flex; flex-wrap: wrap; gap: 8px; margin: 18px 0; }
.subtab { padding: 8px 14px; border-radius: 99px; border: 1px solid var(--border); background: var(--surface); color: var(--muted); font-size: 11px; font-weight: 700; letter-spacing: .7px; cursor: pointer; text-transform: uppercase; }
.subtab.active { background: var(--text); color: var(--bg); border-color: var(--text); }
.switch-row { display: flex; justify-content: space-between; align-items: center; gap: 14px; }
.toggle { position: relative; width: 52px; height: 28px; display: inline-block; }
.toggle input { opacity: 0; width: 0; height: 0; }
.slider { position: absolute; inset: 0; background: #475569; border-radius: 99px; cursor: pointer; transition: .2s; }
.slider:before { content: ""; position: absolute; width: 22px; height: 22px; left: 3px; top: 3px; background: #fff; border-radius: 50%; transition: .2s; }
input:checked + .slider { background: var(--ok); }
input:checked + .slider:before { transform: translateX(24px); }
.cat-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 12px; margin-top: 14px; }
.cat-item { display: flex; justify-content: space-between; align-items: center; padding: 14px; border-radius: 12px; background: var(--bg); border: 1px solid var(--border); }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 11px 10px; border-bottom: 1px solid var(--border); }
.badge-HIGH { background: #ef444422; color: #f87171; padding: 3px 8px; border-radius: 6px; font-weight: 700; font-size: 11px; }
.badge-MEDIUM { background: #f59e0b22; color: #fbbf24; padding: 3px 8px; border-radius: 6px; font-weight: 700; font-size: 11px; }
.badge-LOW { background: #10b98122; color: #34d399; padding: 3px 8px; border-radius: 6px; font-weight: 700; font-size: 11px; }
.hidden { display: none !important; }
.err { color: var(--bad); font-size: 12px; margin-top: 8px; min-height: 18px; }
</style>
</head>
<body>

<header class="topbar">
  <div class="brand">
    <div class="brand-badge">&#128737;</div>
    <div>CyberGuard <small>Early Warning System</small></div>
  </div>

  <nav class="steps">
    <button class="step-btn active" id="nav-gate" onclick="goView('gate')">01 Access Gate</button>
    <button class="step-btn" id="nav-mod" onclick="goView('mod')">02 Moderator Console <span class="dot" id="mod-dot"></span></button>
    <button class="step-btn" id="nav-user" onclick="goView('user')">03 User Studio</button>
  </nav>

  <div class="user-pill">
    <button class="icon-btn" onclick="toggleTheme()" title="Switch Light / Dark Mode">&#9728;</button>
    <div id="hdr-user" class="muted" style="font-weight:600">Guest Session</div>
    <button class="btn-sm hidden" id="hdr-logout" onclick="logout()">Sign Out</button>
  </div>
</header>

<main class="container">

  <!-- VIEW 01: ACCESS GATE (Public New User Registration & Sign In) -->
  <section id="view-gate">
    <div class="gate-grid">
      <div class="hero-panel">
        <div>
          <div class="eyebrow">Multimodal Early-Warning Architecture</div>
          <div class="emblem">&#128737;</div>
          <h1>CyberGuard</h1>
          <p class="muted" style="font-size:15px;line-height:1.6">
            Real-time background protection across <b>Instagram, Facebook, X (Twitter), YouTube, Reddit, TikTok, Discord, and WhatsApp Web</b>. Automatically detects cyberbullying text, hostile emojis, image/meme captions, video labels, and 18+ adult content with instant warning pop-ups.
          </p>
        </div>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:24px">
          <div style="padding:12px;border-radius:12px;background:var(--bg);border:1px solid var(--border)">
            <b style="font-size:12px">Cross-Device Sync</b>
            <div class="muted" style="font-size:11px">One login controls laptop &amp; mobile browsers</div>
          </div>
          <div style="padding:12px;border-radius:12px;background:var(--bg);border:1px solid var(--border)">
            <b style="font-size:12px">Explainable Alerts</b>
            <div class="muted" style="font-size:11px">Trigger cues &amp; thread escalation scoring</div>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="tabs">
          <button class="tab active" id="tab-login" onclick="setAuthMode(false)">Portal Sign In</button>
          <button class="tab" id="tab-reg" onclick="setAuthMode(true)">New User Registration</button>
        </div>

        <label class="lbl">01 / Select Clearance Level</label>
        <div class="role-grid">
          <button type="button" class="role-card active" id="role-user" onclick="setRole('user')">
            <b>User Safety Studio</b>
            <div class="muted" style="font-size:11px">Personal &amp; family device protection</div>
          </button>
          <button type="button" class="role-card" id="role-mod" onclick="setRole('moderator')">
            <b>Moderator Console</b>
            <div class="muted" style="font-size:11px">Audit queue &amp; incident review</div>
          </button>
        </div>

        <div id="reg-name-box" class="hidden">
          <label class="lbl">Full Name</label>
          <input id="in-name" placeholder="e.g. Ammu">
        </div>

        <label class="lbl">Email Address or Phone Number</label>
        <input id="in-id" placeholder="e.g. ammu@example.com or +91 9876543210">

        <label class="lbl">Password (6+ Characters)</label>
        <input id="in-pw" type="password" placeholder="••••••••">

        <button class="primary" id="auth-submit" onclick="submitAuth()">Verify &amp; Enter Safety Studio &rarr;</button>
        <div class="err" id="auth-err"></div>
      </div>
    </div>
  </section>

  <!-- VIEW 02: MODERATOR CONSOLE -->
  <section id="view-mod" class="hidden">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px">
      <div>
        <div class="eyebrow">02 / Moderator Command Center</div>
        <h1>Incident &amp; Content Moderation</h1>
      </div>
      <div style="display:flex;gap:8px">
        <button class="btn-sm" onclick="refreshAll()">&#8635; Sync Live Queue</button>
        <button class="btn-sm" onclick="clearAlerts()">Clear Logs</button>
      </div>
    </div>

    <div class="metrics">
      <div class="card"><div class="eyebrow">Total Alerts</div><div class="metric-val" id="m-total">0</div><div class="muted">Cross-platform detections</div></div>
      <div class="card"><div class="eyebrow">High-Risk Priority</div><div class="metric-val" id="m-high" style="color:var(--bad)">0</div><div class="muted">Immediate blur &amp; warning</div></div>
      <div class="card"><div class="eyebrow">User Reports</div><div class="metric-val" id="m-rep" style="color:var(--warn)">0</div><div class="muted">Submitted for human review</div></div>
      <div class="card"><div class="eyebrow">Connected Devices</div><div class="metric-val" id="m-dev" style="color:var(--ok)">0</div><div class="muted">Active background extensions</div></div>
    </div>

    <div class="card">
      <h2>Live Detection Stream (Instagram, Facebook, X, YouTube &amp; Web)</h2>
      <p class="muted">Every harmful comment, hostile emoji, 18+ page, or flagged media item detected by your browser extension appears here automatically.</p>
      <div style="overflow-x:auto;margin-top:12px">
        <table>
          <thead><tr><th>Time</th><th>Device</th><th>Platform</th><th>Risk Level</th><th>Flagged Content &amp; Trigger Cues</th></tr></thead>
          <tbody id="mod-rows"><tr><td colspan="5" class="muted">No incidents logged yet.</td></tr></tbody>
        </table>
      </div>
    </div>
  </section>

  <!-- VIEW 03: USER SAFETY STUDIO -->
  <section id="view-user" class="hidden">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px">
      <div>
        <div class="eyebrow" id="studio-sub">03 / Protected Safety Studio</div>
        <h1 id="studio-welcome">Welcome</h1>
      </div>
      <div style="padding:7px 14px;border-radius:99px;background:var(--surface);border:1px solid var(--border);font-size:11px;font-weight:700">
        &#128274; CLOUD-SYNCED SESSION
      </div>
    </div>

    <div class="metrics">
      <div class="card"><div class="eyebrow">Items Flagged</div><div class="metric-val" id="u-checked">0</div><div class="muted">Harmful items caught</div></div>
      <div class="card"><div class="eyebrow">Moderate Risk</div><div class="metric-val" id="u-med" style="color:var(--warn)">0</div><div class="muted">Underlined warnings</div></div>
      <div class="card"><div class="eyebrow">High Risk</div><div class="metric-val" id="u-high" style="color:var(--bad)">0</div><div class="muted">Blurred &amp; blocked</div></div>
      <div class="card"><div class="eyebrow">Safety Score</div><div class="metric-val" id="u-score">100%</div><div class="bar"><span id="u-bar" style="width:100%"></span></div></div>
    </div>

    <div class="subtabs">
      <button class="subtab active" id="st-00" onclick="goSub('00')">00 Protection</button>
      <button class="subtab" id="st-01" onclick="goSub('01')">01 Analyze</button>
      <button class="subtab" id="st-02" onclick="goSub('02')">02 My Incidents</button>
      <button class="subtab" id="st-03" onclick="goSub('03')">03 Report &amp; Help</button>
      <button class="subtab" id="st-04" onclick="goSub('04')">04 Get Extension</button>
      <button class="subtab" id="st-05" onclick="goSub('05')">05 How It Works</button>
    </div>

    <!-- Subtab 00: Protection -->
    <div id="sub-00" class="card">
      <div class="switch-row">
        <div>
          <div class="eyebrow">Automatic Background Detection</div>
          <h2 id="prot-status">ON — Protecting every signed-in device</h2>
          <div class="muted">Runs silently across Instagram, Facebook, X, YouTube, Reddit, TikTok, Discord, and all websites.</div>
        </div>
        <label class="toggle"><input type="checkbox" id="prot-sw" checked onchange="saveSettings()"><span class="slider"></span></label>
      </div>
      <div class="cat-grid">
        <div class="cat-item"><div><b>Cyberbullying &amp; Harassment Text</b><div class="muted" style="font-size:11px">Insults, threats, self-harm &amp; slurs</div></div><input type="checkbox" id="cat-bullying" checked onchange="saveSettings()" style="width:20px;height:20px"></div>
        <div class="cat-item"><div><b>Hostile &amp; Threatening Emojis</b><div class="muted" style="font-size:11px">Weapon, violence &amp; harassment emoji cues</div></div><input type="checkbox" id="cat-emoji" checked onchange="saveSettings()" style="width:20px;height:20px"></div>
        <div class="cat-item"><div><b>Images, Memes &amp; Video Captions</b><div class="muted" style="font-size:11px">Scans alt-text, meme captions &amp; video titles</div></div><input type="checkbox" id="cat-media_text" checked onchange="saveSettings()" style="width:20px;height:20px"></div>
        <div class="cat-item"><div><b>18+ / Adult Content Blocker</b><div class="muted" style="font-size:11px">Blurs NSFW images/videos &amp; shows pop-up alert</div></div><input type="checkbox" id="cat-adult" checked onchange="saveSettings()" style="width:20px;height:20px"></div>
      </div>
    </div>

    <!-- Subtab 01: Live Analyzer -->
    <div id="sub-01" class="card hidden">
      <div class="eyebrow">Interactive Early-Warning Sandbox</div>
      <h2>Test Any Comment, Post, or Caption</h2>
      <textarea id="ana-text" rows="3" placeholder="Paste any social media comment or message to test risk scoring..."></textarea>
      <button class="primary" style="width:auto;padding:10px 20px" onclick="runAnalyze()">Run CyberGuard Analysis</button>
      <div id="ana-out" style="margin-top:14px;font-weight:700"></div>
    </div>

    <!-- Subtab 02: My Incidents -->
    <div id="sub-02" class="card hidden">
      <div class="eyebrow">Personal Protection Log</div>
      <h2>Recent Alerts Blocked on Your Devices</h2>
      <div id="user-incidents" style="margin-top:12px" class="muted">No incidents detected yet.</div>
    </div>

    <!-- Subtab 03: Report & Help -->
    <div id="sub-03" class="card hidden">
      <div class="eyebrow">Direct Escalation &amp; Support</div>
      <h2>Report Severe Harassment or Cyberbullying</h2>
      <label class="lbl">Platform (Instagram, Facebook, X, YouTube, etc.)</label>
      <input id="rep-plat" placeholder="e.g. Instagram">
      <label class="lbl">Incident Details / Username / Link</label>
      <textarea id="rep-det" rows="3" placeholder="Describe what happened..."></textarea>
      <button class="primary" style="width:auto;padding:10px 20px" onclick="sendReport()">Submit Report to Moderator Queue</button>
      <div id="rep-msg" style="margin-top:10px;color:var(--ok);font-weight:600"></div>
    </div>

    <!-- Subtab 04: Get Extension -->
    <div id="sub-04" class="card hidden">
      <div class="eyebrow">Browser Background Guard</div>
      <h2>Connect Your Browser Extension in 3 Steps</h2>
      <ol style="line-height:1.8;font-size:14px">
        <li>Open <b>chrome://extensions</b> (or <b>about:debugging</b> in Firefox) and load the included extension folder.</li>
        <li>Click the CyberGuard shield icon in your toolbar and sign in with your same email/phone and password.</li>
        <li>Enter this server URL under <b>Sync across my devices</b>: <code id="srv-url" style="background:var(--bg);padding:3px 8px;border-radius:6px"></code></li>
      </ol>
    </div>

    <!-- Subtab 05: How It Works -->
    <div id="sub-05" class="card hidden">
      <div class="eyebrow">System Pipeline</div>
      <h2>How CyberGuard Protects You Automatically</h2>
      <p class="muted" style="line-height:1.7;font-size:14px">
        1. <b>DOM &amp; Media Observer:</b> Watches dynamic feeds on Instagram, Facebook, X, YouTube, and Reddit in real time.<br>
        2. <b>Multimodal Feature Scoring:</b> Evaluates text n-grams, leet-speak obfuscation, hostile emojis, image captions, video labels, and 18+ metadata.<br>
        3. <b>Instant Pop-Up &amp; Auto-Blur:</b> High-risk content is blurred immediately with an on-screen pop-up warning; click to reveal only if desired.<br>
        4. <b>Cloud Sync:</b> Syncs your ON/OFF switch and incident history across every signed-in browser.
      </p>
    </div>
  </section>

</main>

<script>
let session = JSON.parse(localStorage.getItem("cg_session") || "null");
let isReg = false, selectedRole = "user";
document.getElementById("srv-url").textContent = location.origin;

function toggleTheme() {
  const html = document.documentElement;
  html.setAttribute("data-theme", html.getAttribute("data-theme") === "dark" ? "light" : "dark");
}

function setAuthMode(reg) {
  isReg = reg;
  document.getElementById("tab-login").classList.toggle("active", !reg);
  document.getElementById("tab-reg").classList.toggle("active", reg);
  document.getElementById("reg-name-box").classList.toggle("hidden", !reg);
  document.getElementById("auth-submit").textContent = reg ? "Create Account & Enter Studio →" : "Verify & Enter Safety Studio →";
  document.getElementById("auth-err").textContent = "";
}

function setRole(r) {
  selectedRole = r;
  document.getElementById("role-user").classList.toggle("active", r === "user");
  document.getElementById("role-mod").classList.toggle("active", r === "moderator");
}

function goView(v) {
  if (v !== "gate" && !session) { v = "gate"; }
  ["gate", "mod", "user"].forEach(id => {
    document.getElementById("view-" + id).classList.toggle("hidden", id !== v);
    document.getElementById("nav-" + id).classList.toggle("active", id === v);
  });
  if (session) refreshAll();
}

function goSub(code) {
  ["00", "01", "02", "03", "04", "05"].forEach(c => {
    document.getElementById("sub-" + c).classList.toggle("hidden", c !== code);
    document.getElementById("st-" + c).classList.toggle("active", c === code);
  });
}

async function submitAuth() {
  const err = document.getElementById("auth-err");
  err.textContent = "";
  const body = {
    name: document.getElementById("in-name").value.trim(),
    identifier: document.getElementById("in-id").value.trim(),
    password: document.getElementById("in-pw").value,
    role: selectedRole,
    device: "Web Safety Studio"
  };
  const r = await fetch(isReg ? "/api/register" : "/api/login", {
    method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)
  });
  const j = await r.json();
  if (!r.ok) { err.textContent = j.error || "Authentication failed"; return; }
  session = { token: j.token, name: j.name, id: body.identifier, role: j.role || selectedRole };
  localStorage.setItem("cg_session", JSON.stringify(session));
  applySessionUI();
  goView(selectedRole === "moderator" ? "mod" : "user");
}

function logout() {
  session = null;
  localStorage.removeItem("cg_session");
  applySessionUI();
  goView("gate");
}

function applySessionUI() {
  const loggedIn = !!session;
  document.getElementById("hdr-logout").classList.toggle("hidden", !loggedIn);
  document.getElementById("hdr-user").textContent = loggedIn ? `${session.name} (${session.id})` : "Guest Session";
  if (loggedIn) {
    document.getElementById("studio-welcome").textContent = "Welcome, " + session.name;
    document.getElementById("studio-sub").textContent = "03 / PROTECTED SAFETY STUDIO · " + session.id.toUpperCase();
  }
}

async function refreshAll() {
  if (!session) return;
  const h = { Authorization: "Bearer " + session.token };
  const [pRes, eRes, rRes] = await Promise.all([
    fetch("/api/protection", { headers: h }),
    fetch("/api/events", { headers: h }),
    fetch("/api/reports", { headers: h })
  ]);
  if (pRes.status === 401) return logout();
  const prot = await pRes.json(), evs = await eRes.json(), reps = await rRes.json();

  document.getElementById("prot-sw").checked = prot.enabled;
  document.getElementById("prot-status").textContent = prot.enabled ? "ON — Protecting every signed-in device" : "OFF — Background scanning paused";
  ["bullying", "emoji", "media_text", "adult"].forEach(k => {
    document.getElementById("cat-" + k).checked = !!prot.categories[k];
  });

  const highCount = evs.filter(e => e.level === "HIGH").length;
  const medCount = evs.filter(e => e.level !== "HIGH").length;
  document.getElementById("u-checked").textContent = evs.length;
  document.getElementById("u-med").textContent = medCount;
  document.getElementById("u-high").textContent = highCount;
  const score = evs.length === 0 ? 100 : Math.max(12, Math.round(100 - (highCount * 15 + medCount * 5)));
  document.getElementById("u-score").textContent = score + "%";
  document.getElementById("u-bar").style.width = score + "%";

  document.getElementById("m-total").textContent = evs.length;
  document.getElementById("m-high").textContent = highCount;
  document.getElementById("m-rep").textContent = reps.length;
  document.getElementById("m-dev").textContent = prot.devices.length;
  document.getElementById("mod-dot").classList.toggle("ok", prot.enabled);

  const rowsHtml = evs.map(e => `<tr>
    <td>${new Date(e.t * 1000).toLocaleTimeString()}</td>
    <td>${e.device}</td>
    <td><b>${e.host}</b></td>
    <td><span class="badge-${e.level}">${e.level}</span></td>
    <td>${e.text}</td>
  </tr>`).join("") || '<tr><td colspan="5" class="muted">No incidents logged yet. Browse Instagram, Facebook, X, or YouTube with the extension active.</td></tr>';
  document.getElementById("mod-rows").innerHTML = rowsHtml;

  document.getElementById("user-incidents").innerHTML = evs.length
    ? evs.slice(0, 15).map(e => `<div style="padding:10px 0;border-bottom:1px solid var(--border)"><span class="badge-${e.level}">${e.level}</span> <b>${e.host}</b> · ${e.text}</div>`).join("")
    : "No incidents detected yet.";
}

async function saveSettings() {
  if (!session) return;
  const cats = {};
  ["bullying", "emoji", "media_text", "adult"].forEach(k => cats[k] = document.getElementById("cat-" + k).checked);
  await fetch("/api/protection", {
    method: "PUT",
    headers: { "Content-Type": "application/json", Authorization: "Bearer " + session.token },
    body: JSON.stringify({ enabled: document.getElementById("prot-sw").checked, categories: cats })
  });
  refreshAll();
}

async function runAnalyze() {
  const r = await fetch("/api/analyze", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text: document.getElementById("ana-text").value })
  });
  const j = await r.json();
  const out = document.getElementById("ana-out");
  out.innerHTML = `<span class="badge-${j.level}">${j.level} RISK (${j.score.toFixed(2)})</span> ${j.cues.length ? "· Detected cues: " + j.cues.join(", ") : "· No harmful cues found."}`;
}

async function runMediaAnalyze() {
  const fileInput = document.getElementById("ana-file");
  if (!fileInput.files.length) return alert("Select an image or video first.");
  const fd = new FormData();
  fd.append("file", fileInput.files[0]);
  const r = await fetch("/api/analyze/media", { method: "POST", body: fd });
  const j = await r.json();
  if (!r.ok) return alert(j.error || "Upload failed");
  const out = document.getElementById("ana-out");
  out.innerHTML = `<span class="badge-${j.level}">${j.level} RISK (${j.score.toFixed(2)})</span> [${j.media_type.toUpperCase()}] ${j.cues.length ? "· Cues: " + j.cues.join(", ") : "· No harmful cues detected."}`;
}

async function sendReport() {
  if (!session) return;
  await fetch("/api/reports", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer " + session.token },
    body: JSON.stringify({ platform: document.getElementById("rep-plat").value, details: document.getElementById("rep-det").value })
  });
  document.getElementById("rep-det").value = "";
  document.getElementById("rep-msg").textContent = "✓ Report submitted to Moderator Console.";
  refreshAll();
}

async function clearAlerts() {
  if (!session) return;
  await fetch("/api/events", { method: "DELETE", headers: { Authorization: "Bearer " + session.token } });
  refreshAll();
}

applySessionUI();
if (session) goView("user");
setInterval(() => { if (session) refreshAll(); }, 10000);
</script>
</body>
</html>
"""

@app.get("/")
def index():
    return render_template_string(STUDIO_HTML)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8000)))
