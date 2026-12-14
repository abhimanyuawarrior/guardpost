"""GuardPost - Security guard management console (Streamlit + SQLite).
Run:  pip install -r requirements.txt
      streamlit run app.py
First login: admin / Admin@123  (change it in Settings)
"""
import hashlib, hmac, math, os, random, re, sqlite3
from contextlib import closing
from datetime import datetime, date, timedelta
from urllib.error import URLError
from urllib.parse import parse_qs, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

import firebase_admin
import pandas as pd
import pydeck as pdk
import streamlit as st
from firebase_admin import credentials, firestore
from firebase_admin.exceptions import FirebaseError
from google.api_core.exceptions import GoogleAPICallError
from google.auth.exceptions import GoogleAuthError
from streamlit_geolocation import streamlit_geolocation

DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "guardpost.db")
FIREBASE_PROJECT_ID = "security-guard-8a278"
st.set_page_config(page_title="GuardPost", page_icon="🛡️", layout="wide")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, full_name TEXT,
  password TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'supervisor', active INTEGER DEFAULT 1, created TEXT, guard_id INTEGER);
CREATE TABLE IF NOT EXISTS login_log(id INTEGER PRIMARY KEY, username TEXT, ts TEXT, success INTEGER);
CREATE TABLE IF NOT EXISTS sites(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, address TEXT,
  lat REAL, lon REAL, radius INTEGER DEFAULT 300);
CREATE TABLE IF NOT EXISTS guards(id INTEGER PRIMARY KEY, code TEXT, name TEXT NOT NULL, phone TEXT, address TEXT,
  dob TEXT, id_proof TEXT, emergency TEXT, site_id INTEGER REFERENCES sites(id) ON DELETE SET NULL,
  shift_start TEXT DEFAULT '08:00', shift_end TEXT DEFAULT '16:00', status TEXT DEFAULT 'Active', joined TEXT);
CREATE TABLE IF NOT EXISTS attendance(id INTEGER PRIMARY KEY, guard_id INTEGER REFERENCES guards(id) ON DELETE CASCADE,
  day TEXT, check_in TEXT, check_out TEXT, status TEXT, lat REAL, lon REAL, in_fence INTEGER, out_fence INTEGER,
  UNIQUE(guard_id, day));
CREATE TABLE IF NOT EXISTS pings(id INTEGER PRIMARY KEY, guard_id INTEGER REFERENCES guards(id) ON DELETE CASCADE,
  ts TEXT, lat REAL, lon REAL);
"""

# ---------- database ----------
def _con():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c

def q(sql, args=(), one=False):
    with closing(_con()) as c:
        rows = c.execute(sql, args).fetchall()
    return (rows[0] if rows else None) if one else rows

def run(sql, args=()):
    with closing(_con()) as c:
        cur = c.execute(sql, args)
        c.commit()
        return cur.lastrowid

def df(sql, args=()):
    with closing(_con()) as c:
        return pd.read_sql_query(sql, c, params=args)

def hash_pw(p, salt=None):
    salt = salt or os.urandom(16).hex()
    h = hashlib.pbkdf2_hmac("sha256", p.encode(), bytes.fromhex(salt), 200_000).hex()
    return f"{salt}${h}"

def check_pw(p, stored):
    salt, _ = stored.split("$")
    return hmac.compare_digest(hash_pw(p, salt), stored)

def init_db():
    with closing(_con()) as c:
        c.executescript(SCHEMA)
        user_columns = {row["name"] for row in c.execute("PRAGMA table_info(users)").fetchall()}
        if "guard_id" not in user_columns:
            c.execute("ALTER TABLE users ADD COLUMN guard_id INTEGER")
        attendance_columns = {row["name"] for row in c.execute("PRAGMA table_info(attendance)").fetchall()}
        if "out_fence" not in attendance_columns:
            c.execute("ALTER TABLE attendance ADD COLUMN out_fence INTEGER")
        c.commit()
    if not q("SELECT 1 FROM users LIMIT 1"):
        run("INSERT INTO users(username,full_name,password,role,created) VALUES(?,?,?,?,?)",
            ("admin", "Administrator", hash_pw("Admin@123"), "admin", datetime.now().isoformat()))

# ---------- helpers ----------
def haversine(a, b, c, d):
    r = 6371000
    p1, p2 = math.radians(a), math.radians(c)
    dp, dl = p2 - p1, math.radians(d - b)
    x = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(x))

def hhmm(ts):
    return "-" if (ts is None or pd.isna(ts)) else str(ts)[11:16]

def is_admin():
    return st.session_state.get("user", {}).get("role") == "admin"

def sites_map():
    return {r["name"]: r["id"] for r in q("SELECT id,name FROM sites ORDER BY name")}

def guard_options(active_only=True):
    rows = q("SELECT id,code,name FROM guards" + (" WHERE status='Active'" if active_only else "") + " ORDER BY name")
    return {f"{r['name']} ({r['code']})": r["id"] for r in rows}

def log_ping(gid, lat, lon, ts=None):
    run("INSERT INTO pings(guard_id,ts,lat,lon) VALUES(?,?,?,?)", (gid, (ts or datetime.now()).isoformat(timespec="seconds"), lat, lon))

@st.cache_resource
def firebase_db():
    try:
        app = firebase_admin.get_app("guardpost")
    except ValueError:
        service_account_path = os.getenv("FIREBASE_SERVICE_ACCOUNT_PATH")
        if not service_account_path:
            raise RuntimeError(
                "Firebase service-account credentials are not configured. "
                "Set FIREBASE_SERVICE_ACCOUNT_PATH to a private service-account JSON file."
            )
        firebase_credential = credentials.Certificate(service_account_path)
        app = firebase_admin.initialize_app(
            firebase_credential,
            {"projectId": os.getenv("FIREBASE_PROJECT_ID", FIREBASE_PROJECT_ID)},
            name="guardpost",
        )
    return firestore.client(app=app)

def valid_location(lat, lon):
    if lat is None or lon is None:
        return False
    try:
        lat, lon = float(lat), float(lon)
    except (TypeError, ValueError):
        return False
    return math.isfinite(lat) and math.isfinite(lon) and -90 <= lat <= 90 and -180 <= lon <= 180

def _google_maps_coordinates(url):
    parsed = urlparse(url)
    if not parsed.hostname:
        return None

    coordinates = re.search(r"!3d(-?\d+(?:\.\d+)?)!4d(-?\d+(?:\.\d+)?)", url)
    if coordinates:
        lat, lon = map(float, coordinates.groups())
        return (lat, lon) if valid_location(lat, lon) else None

    pair_pattern = re.compile(r"(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)")
    candidates = [parsed.path]
    query = parse_qs(parsed.query)
    candidates.extend(value for key in ("q", "query", "ll", "center") for value in query.get(key, []))
    for candidate in candidates:
        coordinates = pair_pattern.search(candidate)
        if coordinates:
            lat, lon = map(float, coordinates.groups())
            if valid_location(lat, lon):
                return lat, lon
    return None

class _GoogleMapsRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        destination = urlparse(newurl)
        allowed_hosts = {"maps.app.goo.gl", "goo.gl", "google.com", "www.google.com", "maps.google.com"}
        if destination.scheme != "https" or destination.hostname not in allowed_hosts:
            raise URLError("Google Maps link redirected to an unsupported host.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def google_maps_coordinates(link):
    parsed = urlparse(link.strip())
    allowed_map_host = (
        parsed.hostname in {"maps.app.goo.gl", "goo.gl", "google.com", "www.google.com", "maps.google.com"}
        or (parsed.hostname or "").endswith(".google.com")
    )
    if parsed.scheme not in {"http", "https"} or not allowed_map_host:
        return None

    coordinates = _google_maps_coordinates(link)
    if coordinates:
        return coordinates
    if parsed.hostname not in {"maps.app.goo.gl", "goo.gl"}:
        return None

    request = Request(link.strip(), headers={"User-Agent": "GuardPost/1.0"})
    with build_opener(_GoogleMapsRedirectHandler()).open(request, timeout=5) as response:
        return _google_maps_coordinates(response.geturl())

def record_guard_location(gid, lat, lon, accuracy=None, when=None, event="location"):
    if not valid_location(lat, lon):
        raise ValueError("A valid device location is required.")
    lat, lon = float(lat), float(lon)
    when = when or datetime.now().astimezone()
    if when.tzinfo is None:
        when = when.astimezone()
    log_ping(gid, lat, lon, when)
    service_account_path = os.getenv("FIREBASE_SERVICE_ACCOUNT_PATH")
    if not service_account_path:
        return "Location saved locally. Firebase sync skipped because credentials are not configured."
    location = {
        "guard_id": int(gid),
        "latitude": float(lat),
        "longitude": float(lon),
        "accuracy_m": float(accuracy) if accuracy is not None else None,
        "event": event,
        "recorded_at": when,
    }
    try:
        db = firebase_db()
        batch = db.batch()
        batch.set(db.collection("guard_location_history").document(), location)
        batch.set(db.collection("guard_locations").document(str(gid)), location)
        batch.commit()
    except (FirebaseError, GoogleAPICallError, GoogleAuthError, OSError, RuntimeError, ValueError) as exc:
        return f"Location saved locally. Firebase sync failed: {exc}"
    return "Location saved locally and synced to Firebase."

def _location_frame(locations):
    columns = ["guard_id", "code", "name", "site", "ts", "lat", "lon", "accuracy_m"]
    if not locations:
        return pd.DataFrame(columns=columns)
    points = pd.DataFrame(locations).rename(columns={
        "latitude": "lat", "longitude": "lon", "recorded_at": "ts"
    })
    points["ts"] = points["ts"].map(lambda value: value.isoformat() if value else "")
    guards = df("""SELECT g.id guard_id, g.code, g.name, COALESCE(s.name,'-') site
                   FROM guards g LEFT JOIN sites s ON s.id=g.site_id""")
    return points.merge(guards, on="guard_id", how="left")[columns]

def latest_guard_locations():
    if not os.getenv("FIREBASE_SERVICE_ACCOUNT_PATH"):
        points = df("""SELECT g.id guard_id, g.code, g.name, COALESCE(s.name,'-') site,
                               p.ts, p.lat, p.lon, NULL accuracy_m
                        FROM pings p JOIN guards g ON g.id=p.guard_id
                        LEFT JOIN sites s ON s.id=g.site_id
                        WHERE p.id IN (SELECT MAX(id) FROM pings GROUP BY guard_id)""")
        return points
    locations = [snapshot.to_dict() for snapshot in firebase_db().collection("guard_locations").stream()]
    return _location_frame(locations)

def guard_location_history(gid, start_day, end_day):
    if not os.getenv("FIREBASE_SERVICE_ACCOUNT_PATH"):
        points = df("""SELECT g.id guard_id, g.code, g.name, COALESCE(s.name,'-') site,
                              p.ts, p.lat, p.lon, NULL accuracy_m
                       FROM pings p JOIN guards g ON g.id=p.guard_id
                       LEFT JOIN sites s ON s.id=g.site_id
                       WHERE p.guard_id=? AND substr(p.ts,1,10) BETWEEN ? AND ?
                       ORDER BY p.ts""",
                    (int(gid), start_day.isoformat(), end_day.isoformat()))
        return points
    locations = firebase_db().collection("guard_location_history").where("guard_id", "==", int(gid)).stream()
    start, end = start_day.isoformat(), end_day.isoformat()
    points = []
    for snapshot in locations:
        location = snapshot.to_dict()
        recorded_at = location.get("recorded_at")
        if recorded_at and start <= recorded_at.astimezone().date().isoformat() <= end:
            points.append(location)
    frame = _location_frame(points)
    if len(frame):
        frame = frame.sort_values("ts")
    return frame

def do_check_in(gid, lat=None, lon=None, accuracy=None, when=None):
    if not valid_location(lat, lon):
        return False, "Fetch the guard's current device location before checking in."
    lat, lon = float(lat), float(lon)
    g = q("SELECT g.*, s.lat slat, s.lon slon, s.radius FROM guards g LEFT JOIN sites s ON s.id=g.site_id WHERE g.id=?", (gid,), one=True)
    when = when or datetime.now()
    day = when.date().isoformat()
    if q("SELECT 1 FROM attendance WHERE guard_id=? AND day=?", (gid, day)):
        return False, "A record already exists for this guard today."
    start = datetime.combine(when.date(), datetime.strptime(g["shift_start"], "%H:%M").time())
    status = "Late" if when > start + timedelta(minutes=15) else "Present"
    fence = 1
    if g["slat"] is not None and g["slon"] is not None:
        fence = int(haversine(lat, lon, g["slat"], g["slon"]) <= (g["radius"] or 300))
    location_message = record_guard_location(gid, lat, lon, accuracy, when, "check_in")
    run("INSERT INTO attendance(guard_id,day,check_in,status,lat,lon,in_fence) VALUES(?,?,?,?,?,?,?)",
        (gid, day, when.isoformat(timespec="seconds"), status, lat, lon, fence))
    return True, f"Checked in as {status}. {location_message}" + ("" if fence else " Location is outside the site boundary.")

def do_check_out(gid, lat=None, lon=None, accuracy=None):
    if not valid_location(lat, lon):
        return False, "Fetch the guard's current device location before checking out."
    now = datetime.now()
    row = q("""SELECT a.id, s.lat slat, s.lon slon, s.radius
               FROM attendance a JOIN guards g ON g.id=a.guard_id
               LEFT JOIN sites s ON s.id=g.site_id
               WHERE a.guard_id=? AND a.day=? AND a.check_in IS NOT NULL AND a.check_out IS NULL""",
            (gid, now.date().isoformat()), one=True)
    if not row:
        return False, "No open check-in found for today."
    lat, lon = float(lat), float(lon)
    fence = 1
    if row["slat"] is not None and row["slon"] is not None:
        fence = int(haversine(lat, lon, row["slat"], row["slon"]) <= (row["radius"] or 300))
    location_message = record_guard_location(gid, lat, lon, accuracy, now, "check_out")
    run("UPDATE attendance SET check_out=?,out_fence=? WHERE id=?",
        (now.isoformat(timespec="seconds"), fence, row["id"]))
    outside_message = "" if fence else " Checkout location is outside the site boundary."
    return True, f"Checked out.{outside_message} {location_message}"

def register(day):
    d = df("""SELECT g.id, g.code, g.name, COALESCE(s.name,'-') site, g.shift_start||' - '||g.shift_end shift,
              COALESCE(a.status,'Absent') status, a.check_in, a.check_out, a.in_fence, a.out_fence
              FROM guards g LEFT JOIN sites s ON s.id=g.site_id
              LEFT JOIN attendance a ON a.guard_id=g.id AND a.day=? WHERE g.status='Active' ORDER BY g.name""", (day,))
    d["In"] = d["check_in"].map(hhmm)
    d["Out"] = d["check_out"].map(hhmm)
    d["On site"] = d["in_fence"].map(lambda v: "-" if pd.isna(v) else ("Yes" if v == 1 else "Outside"))
    d["Out site"] = d["out_fence"].map(lambda v: "-" if pd.isna(v) else ("Yes" if v == 1 else "Outside"))
    return d

def show_map(points=None, path=None, sites=None, tip="{name}\n{ts}", show_codes=False):
    layers = []
    if sites is not None and len(sites):
        layers.append(pdk.Layer("ScatterplotLayer", sites, get_position="[lon, lat]", get_radius="radius",
                                get_fill_color=[15, 118, 110, 45], get_line_color=[15, 118, 110], stroked=True,
                                line_width_min_pixels=1, pickable=True))
    if path:
        layers.append(pdk.Layer("PathLayer", [{"path": path}], get_path="path", get_color=[217, 119, 6],
                                width_min_pixels=3))
    if points is not None and len(points):
        layers.append(pdk.Layer("ScatterplotLayer", points, get_position="[lon, lat]", get_radius=25,
                                radius_min_pixels=6, get_fill_color=[18, 38, 58], get_line_color=[255, 255, 255],
                                stroked=True, line_width_min_pixels=2, pickable=True))
        if show_codes and "code" in points.columns:
            labeled_points = points[points["code"].notna()]
            if len(labeled_points):
                layers.append(pdk.Layer("TextLayer", labeled_points, get_position="[lon, lat]", get_text="code",
                                        get_size=14, get_color=[18, 38, 58], get_pixel_offset=[0, -18],
                                        get_alignment_baseline="'bottom'", background=True,
                                        background_color=[255, 255, 255, 220], background_padding=[4, 2]))
    base = points if points is not None and len(points) else sites
    if base is None or not len(base):
        st.info("No locations to show yet.")
        return
    st.pydeck_chart(pdk.Deck(layers=layers, tooltip={"text": tip},
                             initial_view_state=pdk.ViewState(latitude=float(base["lat"].mean()),
                                                              longitude=float(base["lon"].mean()), zoom=12)))

# ---------- style ----------
CSS = """
<style>
:root {
    --gp-navy: #0b1727;
    --gp-teal: #20b7a6;
    --gp-text: #f4f7fa;
    --gp-muted: #b6c4d0;
    --gp-border: #294158;
}

html, body, [class*="css"] {
    font-family: Inter, "Segoe UI", Arial, sans-serif;
}

.stApp {
    background: linear-gradient(135deg, #091521 0%, #10283b 55%, #16394b 100%);
    color: var(--gp-text);
}

.block-container {
    max-width: 1280px;
    padding: 1.4rem 2rem 2.5rem;
}

h1, h2, h3, h4 {
    color: var(--gp-text) !important;
    letter-spacing: -.02em;
}

h2 {
    font-size: 1.75rem !important;
    font-weight: 700 !important;
    margin-bottom: .15rem !important;
}

.page-sub {
    color: var(--gp-muted);
    margin: 0 0 1.35rem;
    font-size: .92rem;
}

[data-testid="stSidebar"] {
    background: #081520;
    border-right: 1px solid #1c3548;
    min-width: 230px;
}

[data-testid="stSidebar"] > div:first-child {
    padding: 1.1rem .8rem 1.2rem;
}

[data-testid="stSidebar"] h2,
[data-testid="stSidebar"] h3,
[data-testid="stSidebar"] p,
[data-testid="stSidebar"] .stCaption {
    color: #f7fafc !important;
}

.sidebar-brand {
    display: flex;
    align-items: center;
    gap: .65rem;
    margin: .15rem .25rem 1.1rem;
    padding-bottom: 1rem;
    border-bottom: 1px solid rgba(255,255,255,.12);
}

.sidebar-brand-mark {
    width: 36px;
    height: 36px;
    display: grid;
    place-items: center;
    border-radius: 9px;
    background: #16877b;
    color: white;
    font-size: 1.1rem;
    font-weight: 800;
}

.sidebar-brand-name {
    color: white;
    font-size: 1.12rem;
    font-weight: 800;
}

.sidebar-brand-role {
    color: #b9c8d5;
    font-size: .72rem;
    margin-top: .18rem;
}

[data-testid="stRadio"] {
    padding: 0 .15rem;
}

[data-testid="stRadio"] label {
    border-radius: 8px;
    padding: .48rem .65rem;
    margin: .08rem 0;
    color: #d6e2ea;
}

[data-testid="stRadio"] label:hover {
    background: rgba(255,255,255,.07);
}

[data-testid="stRadio"] div[role="radiogroup"] > label:has(input:checked) {
    background: rgba(255,255,255,.13);
    color: white;
    box-shadow: inset 3px 0 #4bc0b3;
}

[data-testid="stRadio"] div[role="radiogroup"] label > div:first-child {
    display: none;
}

.kpi {
    min-height: 108px;
    background: #132638;
    border: 1px solid var(--gp-border);
    border-radius: 10px;
    padding: 1rem 1.05rem;
    box-shadow: 0 3px 10px rgba(31,55,75,.05);
    border-left: 4px solid var(--kpi-color, #16877b);
}

.kl {
    color: #bdcbd6;
    font-size: .72rem;
    font-weight: 700;
    text-transform: uppercase;
}

.kv {
    color: #ffffff;
    font-size: 1.65rem;
    font-weight: 800;
    margin: .35rem 0 .22rem;
}

.ks {
    color: #9fb1bf;
    font-size: .78rem;
}

.card {
    background: #132638;
    border: 1px solid var(--gp-border);
    border-radius: 10px;
    padding: 1.1rem 1.2rem;
    box-shadow: 0 3px 10px rgba(31,55,75,.05);
    margin-bottom: 1rem;
}

[data-testid="stTabs"] [role="tablist"] {
    border-bottom: 1px solid var(--gp-border);
}

[data-testid="stTabs"] [role="tab"] {
    color: var(--gp-muted);
    padding: .6rem .9rem;
}

[data-testid="stTabs"] [role="tab"][aria-selected="true"] {
    color: var(--gp-teal);
    border-bottom: 3px solid var(--gp-teal);
}

[data-testid="stDataFrame"],
[data-testid="stTable"] {
    border: 1px solid var(--gp-border);
    border-radius: 8px;
    overflow: hidden;
    background: #132638;
}

.stButton > button,
.stFormSubmitButton > button,
[data-testid="stDownloadButton"] > button {
    min-height: 42px;
    border-radius: 9px;
    border: 1px solid #3a5267;
    color: #f7fafc;
    background: #1a3044;
    font-weight: 700;
}

.stButton > button[kind="primary"],
.stFormSubmitButton > button[kind="primary"] {
    background: #16877b !important;
    border-color: #16877b !important;
    color: white !important;
}

.stFormSubmitButton button,
[data-testid="stFormSubmitButton"] button {
    background: #16877b !important;
    border-color: #16877b !important;
    color: white !important;
}

[data-testid="stHeader"] {
    display: none;
}

.stTextInput input,
.stTextArea textarea,
.stNumberInput input,
.stDateInput input,
.stSelectbox [data-baseweb="select"] > div,
.stTimeInput input {
    border-radius: 8px !important;
    border: 1px solid #5a7185 !important;
    background: #132638 !important;
    color: #ffffff !important;
    caret-color: #ffffff !important;
}

.stTextInput input:focus,
.stTextArea textarea:focus,
.stNumberInput input:focus,
.stDateInput input:focus {
    border-color: #20b7a6 !important;
    box-shadow: 0 0 0 1px #20b7a6 !important;
}

input,
textarea,
select {
    color: #ffffff !important;
    -webkit-text-fill-color: #ffffff !important;
}

input::placeholder,
textarea::placeholder {
    color: #9fb1bf !important;
    -webkit-text-fill-color: #9fb1bf !important;
    opacity: 1;
}

[data-testid="stTextInput"] label,
[data-testid="stTextArea"] label,
[data-testid="stNumberInput"] label,
[data-testid="stDateInput"] label,
[data-testid="stSelectbox"] label,
[data-testid="stTimeInput"] label {
    color: #dce7ef !important;
}

[data-testid="stAlert"] {
    border-radius: 10px;
    border-width: 1px;
}

.brand {
    display: none;
}

.brand h1 {
    display: none;
}

.brand p {
    display: none;
}

.brand-label {
    display: none;
}

.pill {
    display: none;
}

.login-card {
    display: none;
}

.login-card h2 {
    display: none;
}

.login-logo {
    display: inline-grid;
    place-items: center;
    width: 48px;
    height: 48px;
    border-radius: 12px;
    background: #20b7a6;
    color: white;
    font-size: 1.25rem;
    font-weight: 800;
    margin: 0 auto .8rem;
}

.login-title {
    text-align: center;
    color: #ffffff;
    font-size: 1.8rem;
    font-weight: 800;
    margin-bottom: .25rem;
}

.login-sub {
    text-align: center;
    color: #b6c4d0;
    margin-bottom: 1.2rem;
}

[data-testid="stForm"] {
    border: 1px solid #355168;
    border-radius: 12px;
    padding: 1.25rem;
    background: #102234;
    box-shadow: 0 12px 30px rgba(0,0,0,.28);
}

@media (max-width: 900px) {
    .block-container {
        padding: 1rem;
    }
}
</style>
"""
def head(title, sub=""):
    st.markdown(f"<h2>{title}</h2><div class='page-sub'>{sub}</div>", unsafe_allow_html=True)

def kpi(label, value, color="#0F766E", sub=""):
    st.markdown(f"<div class='kpi' style='--kpi-color:{color}'><div class='kl'>{label}</div>"
                f"<div class='kv'>{value}</div><div class='ks'>{sub}</div></div>", unsafe_allow_html=True)

# ---------- auth ----------
def attempt_login(username, password):
    u = username.strip().lower()
    since = (datetime.now() - timedelta(minutes=10)).isoformat()
    fails = q("SELECT COUNT(*) n FROM login_log WHERE username=? AND success=0 AND ts>?", (u, since), one=True)["n"]
    if fails >= 5:
        return None, "Too many failed attempts. Try again in 10 minutes."
    row = q("SELECT * FROM users WHERE username=?", (u,), one=True)
    ok = bool(row and row["active"] and check_pw(password, row["password"]))
    run("INSERT INTO login_log(username,ts,success) VALUES(?,?,?)", (u, datetime.now().isoformat(timespec="seconds"), int(ok)))
    if not ok:
        return None, "Incorrect username or password, or the account is disabled."
    return dict(id=row["id"], username=row["username"], name=row["full_name"] or row["username"], role=row["role"], guard_id=row["guard_id"]), ""

def login_page():
    st.markdown("<style>[data-testid='stSidebar']{display:none}[data-testid='stHeader']{display:none}</style>", unsafe_allow_html=True)
    st.markdown("<div style='height:2.5rem'></div>", unsafe_allow_html=True)
    left, middle, right = st.columns([1, 1.2, 1], gap="medium")
    with middle:
        st.markdown(
            "<div class='login-logo'>G</div>"
            "<div class='login-title'>GuardPost</div>"
            "<div class='login-sub'>Sign in to your account</div>",
            unsafe_allow_html=True,
        )
        with st.form("login"):
            u = st.text_input("Username", placeholder="Enter your username")
            p = st.text_input("Password", type="password", placeholder="Enter your password")
            go = st.form_submit_button("Sign in", type="primary", use_container_width=True)
        if go:
            user, err = attempt_login(u, p)
            if user:
                st.session_state.user = user
                st.rerun()
            st.error(err)
        st.caption("")

# ---------- pages ----------
def page_dashboard():
    head("Dashboard", f"Operations snapshot for {date.today():%A, %d %B %Y}")
    today = date.today().isoformat()
    r = register(today)
    present, late = (r.status == "Present").sum(), (r.status == "Late").sum()
    absent, leave = (r.status == "Absent").sum(), (r.status == "Leave").sum()
    onsite = int(((r.check_in.notna()) & (r.check_out.isna())).sum())
    c = st.columns(5)
    with c[0]: kpi("Active guards", len(r), "#12263A")
    with c[1]: kpi("Present", int(present), "#1A7F4B", "on time")
    with c[2]: kpi("Late", int(late), "#D97706", "over 15 min")
    with c[3]: kpi("Absent / leave", f"{int(absent)} / {int(leave)}", "#B42318", "no check-in yet")
    with c[4]: kpi("On duty now", onsite, "#0F766E", "checked in, not out")
    st.write("")
    a, b = st.columns([1.4, 1], gap="large")
    with a:
        st.subheader("Live guard locations")
        try:
            pts = latest_guard_locations()
            show_map(pts, sites=df("SELECT name, lat, lon, radius FROM sites WHERE lat IS NOT NULL"),
                     show_codes=True)
        except (RuntimeError, ValueError, OSError, GoogleAPICallError, GoogleAuthError) as exc:
            st.error(f"Firebase location fetch failed: {exc}")
    with b:
        st.subheader("Last 14 days")
        t = df("SELECT day, SUM(status='Present') Present, SUM(status='Late') Late FROM attendance WHERE day>=? GROUP BY day ORDER BY day",
               ((date.today() - timedelta(days=13)).isoformat(),))
        if len(t):
            st.bar_chart(t.set_index("day"), color=["#0F766E", "#D97706"], height=300)
        else:
            st.info("No attendance recorded yet. Mark attendance or load demo data in Settings.")
    st.subheader("Today's register")
    st.dataframe(r[["code", "name", "site", "shift", "status", "In", "Out", "On site", "Out site"]], use_container_width=True, hide_index=True)

def page_guards():
    head("Guards", "Directory, onboarding and records")
    tabs = st.tabs(["Directory", "Add guard", "Edit or remove"] if is_admin() else ["Directory"])
    sm = sites_map()
    with tabs[0]:
        f1, f2, f3 = st.columns([2, 1, 1])
        s = f1.text_input("Search by name, code or phone", label_visibility="collapsed", placeholder="Search by name, code or phone")
        fs = f2.selectbox("Site", ["All sites"] + list(sm), label_visibility="collapsed")
        fst = f3.selectbox("Status", ["All", "Active", "Inactive"], label_visibility="collapsed")
        d = df("""SELECT g.code, g.name, g.phone, s.name site, g.shift_start||' - '||g.shift_end shift, g.status, g.joined, g.emergency, g.address
                  FROM guards g LEFT JOIN sites s ON s.id=g.site_id ORDER BY g.name""")
        if s:
            m = d[["code", "name", "phone"]].astype(str).apply(lambda c: c.str.contains(s, case=False)).any(axis=1)
            d = d[m]
        if fs != "All sites": d = d[d.site == fs]
        if fst != "All": d = d[d.status == fst]
        st.caption(f"{len(d)} guard(s)")
        st.dataframe(d, use_container_width=True, hide_index=True)
        st.download_button("Download CSV", d.to_csv(index=False), "guards.csv", "text/csv")
    if not is_admin():
        return
    with tabs[1]:
        if not sm:
            st.warning("Add at least one site first (Sites page).")
        with st.form("add_guard", clear_on_submit=True):
            c1, c2 = st.columns(2)
            name = c1.text_input("Full name *")
            phone = c2.text_input("Phone *")
            c3, c4 = st.columns(2)
            dob = c3.date_input("Date of birth", value=date(1995, 1, 1), min_value=date(1950, 1, 1), max_value=date.today())
            idp = c4.text_input("ID proof number")
            addr = st.text_area("Address", height=80)
            emg = st.text_input("Emergency contact")
            c5, c6, c7 = st.columns(3)
            site = c5.selectbox("Assigned site", list(sm) or ["-"])
            ss = c6.time_input("Shift start", datetime.strptime("08:00", "%H:%M").time())
            se = c7.time_input("Shift end", datetime.strptime("16:00", "%H:%M").time())
            if st.form_submit_button("Add guard", type="primary"):
                if not name.strip() or not phone.strip():
                    st.error("Name and phone are required.")
                else:
                    gid = run("INSERT INTO guards(name,phone,address,dob,id_proof,emergency,site_id,shift_start,shift_end,joined) VALUES(?,?,?,?,?,?,?,?,?,?)",
                              (name.strip(), phone.strip(), addr, dob.isoformat(), idp, emg, sm.get(site), ss.strftime("%H:%M"), se.strftime("%H:%M"), date.today().isoformat()))
                    run("UPDATE guards SET code=? WHERE id=?", (f"SG-{gid:04d}", gid))
                    st.success(f"Added {name} as SG-{gid:04d}.")
    with tabs[2]:
        go = guard_options(False)
        if not go:
            st.info("No guards yet.")
            return
        pick = st.selectbox("Guard", list(go))
        g = q("SELECT * FROM guards WHERE id=?", (go[pick],), one=True)
        names = list(sm)
        with st.form("edit_guard"):
            c1, c2 = st.columns(2)
            name = c1.text_input("Full name", g["name"])
            phone = c2.text_input("Phone", g["phone"] or "")
            addr = st.text_area("Address", g["address"] or "", height=80)
            emg = st.text_input("Emergency contact", g["emergency"] or "")
            c3, c4, c5, c6 = st.columns(4)
            cur = next((n for n, i in sm.items() if i == g["site_id"]), None)
            site = c3.selectbox("Site", names, index=names.index(cur) if cur else 0)
            ss = c4.time_input("Shift start", datetime.strptime(g["shift_start"], "%H:%M").time())
            se = c5.time_input("Shift end", datetime.strptime(g["shift_end"], "%H:%M").time())
            stt = c6.selectbox("Status", ["Active", "Inactive"], index=0 if g["status"] == "Active" else 1)
            b1, b2, _ = st.columns([1, 1, 3])
            save = b1.form_submit_button("Save changes", type="primary")
            rem = b2.form_submit_button("Delete guard")
        if save:
            run("UPDATE guards SET name=?,phone=?,address=?,emergency=?,site_id=?,shift_start=?,shift_end=?,status=? WHERE id=?",
                (name, phone, addr, emg, sm[site], ss.strftime("%H:%M"), se.strftime("%H:%M"), stt, g["id"]))
            st.success("Saved.")
        if rem:
            run("DELETE FROM guards WHERE id=?", (g["id"],))
            st.success("Guard and their records deleted.")
            st.rerun()

def page_attendance():
    head("Attendance", "Mark duty, review the daily register and monthly reports")
    t1, t2, t3 = st.tabs(["Self check-in", "Daily register", "Monthly report"])
    with t1:
        st.success("Guards mark their own attendance from their phone.")
        st.caption(
            "Create a guard account under Users and access, then share the GuardPost login "
            "with that guard. The guard must allow location access on their own device."
        )
        guard_users = df("""SELECT u.username, g.code, g.name, g.status
                            FROM users u JOIN guards g ON g.id=u.guard_id
                            WHERE u.role='guard'
                            ORDER BY g.name""")
        if len(guard_users):
            st.dataframe(guard_users, use_container_width=True, hide_index=True)
        else:
            st.info("No guard accounts are created yet.")
    with t2:
        d = st.date_input("Date", date.today(), max_value=date.today())
        r = register(d.isoformat())
        st.dataframe(r[["code", "name", "site", "shift", "status", "In", "Out", "On site", "Out site"]], use_container_width=True, hide_index=True)
        st.download_button("Download CSV", r.drop(columns=["id", "check_in", "check_out", "in_fence", "out_fence"]).to_csv(index=False), f"attendance_{d}.csv", "text/csv")
    with t3:
        c1, c2 = st.columns(2)
        y = c1.number_input("Year", 2020, 2100, date.today().year)
        m = c2.selectbox("Month", range(1, 13), index=date.today().month - 1, format_func=lambda i: date(2000, i, 1).strftime("%B"))
        pre = f"{int(y)}-{m:02d}"
        d = df("""SELECT g.code, g.name, SUM(a.status='Present') Present, SUM(a.status='Late') Late, SUM(a.status='Leave') Leave,
                  ROUND(SUM(CASE WHEN a.check_out IS NOT NULL THEN (julianday(a.check_out)-julianday(a.check_in))*24 END),1) Hours
                  FROM guards g LEFT JOIN attendance a ON a.guard_id=g.id AND a.day LIKE ? WHERE g.status='Active'
                  GROUP BY g.id ORDER BY g.name""", (pre + "%",))
        st.dataframe(d.fillna(0), use_container_width=True, hide_index=True)
        st.download_button("Download CSV", d.to_csv(index=False), f"report_{pre}.csv", "text/csv")

def page_tracking():
    head("Live tracking", "Latest positions, movement history and location logging")
    t1, t2, t3 = st.tabs(["Live positions", "Movement history", "Log a position"])
    with t1:
        try:
            pts = latest_guard_locations()
            show_map(pts, sites=df("SELECT name, lat, lon, radius FROM sites WHERE lat IS NOT NULL"),
                     show_codes=True)
            st.dataframe(pts[["code", "name", "site", "ts", "lat", "lon"]], use_container_width=True, hide_index=True)
        except (RuntimeError, ValueError, OSError, GoogleAPICallError, GoogleAuthError) as exc:
            st.error(f"Firebase location fetch failed: {exc}")
    with t2:
        go = guard_options(False)
        if go:
            c1, c2 = st.columns(2)
            gid = go[c1.selectbox("Guard", list(go), key="hist")]
            rng = c2.date_input("Date range", (date.today() - timedelta(days=1), date.today()))
            a, b = (rng[0], rng[-1]) if isinstance(rng, (tuple, list)) and len(rng) else (date.today(), date.today())
            try:
                h = guard_location_history(gid, a, b)
                if len(h):
                    show_map(h, path=h[["lon", "lat"]].values.tolist())
                    st.dataframe(h[["ts", "lat", "lon", "accuracy_m"]], use_container_width=True, hide_index=True)
                else:
                    st.info("No location history in this range.")
            except (RuntimeError, ValueError, OSError, GoogleAPICallError, GoogleAuthError) as exc:
                st.error(f"Firebase location history fetch failed: {exc}")
    with t3:
        st.caption("Fetch the current location on the guard's device. It is saved locally and synced to Firebase when configured.")
        go = guard_options()
        if go:
            g = st.selectbox("Guard", list(go), key="tracking_guard")
            location = streamlit_geolocation()
            ready = (
                isinstance(location, dict)
                and valid_location(location.get("latitude"), location.get("longitude"))
            )
            if ready:
                la, lo = location["latitude"], location["longitude"]
                accuracy = location.get("accuracy")
                st.success(f"Location fetched: {float(la):.6f}, {float(lo):.6f}")
            else:
                la, lo, accuracy = None, None, None
                st.warning("Fetch location and allow browser location permission before saving.")
            if st.button("Save position", type="primary", disabled=not ready):
                try:
                    message = record_guard_location(go[g], la, lo, accuracy)
                    st.success(message)
                except (RuntimeError, ValueError, OSError, GoogleAPICallError, GoogleAuthError) as exc:
                    st.error(f"Location save failed: {exc}")

def page_sites():
    head("Sites", "Client locations and their allowed boundary")
    d = df("SELECT s.name, s.address, s.lat, s.lon, s.radius, (SELECT COUNT(*) FROM guards g WHERE g.site_id=s.id AND g.status='Active') guards FROM sites s ORDER BY s.name")
    st.dataframe(d, use_container_width=True, hide_index=True)
    if not is_admin():
        return
    st.caption("Check-in and check-out locations are marked inside or outside each site's radius. Outside locations are still recorded.")
    c1, c2 = st.columns(2, gap="large")
    with c1:
        st.subheader("Add site")
        with st.form("add_site", clear_on_submit=True):
            n = st.text_input("Site name *")
            a = st.text_input("Address")
            maps_link = st.text_input("Google Maps link (optional)", placeholder="Paste a Google Maps share link")
            x, y = st.columns(2)
            manual_lat = x.text_input("Latitude (manual)", placeholder="e.g. 19.076000")
            manual_lon = y.text_input("Longitude (manual)", placeholder="e.g. 72.877700")
            rad = st.number_input("Boundary radius (metres)", 20, 5000, 300)
            if st.form_submit_button("Add site", type="primary"):
                coordinates = None
                location_source = None
                link_error = None
                if maps_link.strip():
                    try:
                        coordinates = google_maps_coordinates(maps_link)
                    except (URLError, TimeoutError, ValueError) as exc:
                        link_error = str(exc)
                    if coordinates:
                        location_source = "Google Maps link"

                if coordinates is None and (manual_lat.strip() or manual_lon.strip()):
                    if not manual_lat.strip() or not manual_lon.strip():
                        st.error("Enter both manual latitude and longitude.")
                    else:
                        try:
                            manual_coordinates = (float(manual_lat), float(manual_lon))
                        except ValueError:
                            st.error("Latitude and longitude must be valid numbers.")
                        else:
                            if valid_location(*manual_coordinates):
                                coordinates = manual_coordinates
                                location_source = "manual coordinates"
                            else:
                                st.error("Latitude must be between -90 and 90, and longitude between -180 and 180.")
                elif coordinates is None and not maps_link.strip():
                    st.error("Paste a Google Maps link or enter both manual coordinates.")

                if coordinates:
                    try:
                        run("INSERT INTO sites(name,address,lat,lon,radius) VALUES(?,?,?,?,?)",
                            (n.strip(), a, coordinates[0], coordinates[1], rad))
                        st.success(f"Site added using {location_source} ({coordinates[0]:.6f}, {coordinates[1]:.6f}).")
                        st.rerun()
                    except sqlite3.IntegrityError:
                        st.error("A site with that name already exists, or the name is empty.")
                elif maps_link.strip() and not manual_lat.strip() and not manual_lon.strip():
                    detail = f" {link_error}" if link_error else ""
                    st.error(f"Could not get coordinates from this Google Maps link.{detail} Enter latitude and longitude manually.")
    with c2:
        st.subheader("Update site radius")
        sm = sites_map()
        if sm:
            edit_site = st.selectbox("Site to edit", list(sm), key="edit_site_radius")
            current_site = q("SELECT radius FROM sites WHERE id=?", (sm[edit_site],), one=True)
            radius = st.number_input(
                "Boundary radius (metres)",
                20,
                5000,
                int(current_site["radius"] or 300),
                key=f"site_radius_{sm[edit_site]}",
            )
            if st.button("Update radius"):
                run("UPDATE sites SET radius=? WHERE id=?", (radius, sm[edit_site]))
                st.success(f"{edit_site} boundary radius updated to {radius} metres.")
                st.rerun()
        else:
            st.info("Add a site before setting its radius.")
        st.divider()
        st.subheader("Remove site")
        sm = sites_map()
        if sm:
            pick = st.selectbox("Site to remove", list(sm), key="remove_site")
            if st.button("Delete site"):
                run("DELETE FROM sites WHERE id=?", (sm[pick],)); st.success("Removed. Guards at this site are now unassigned."); st.rerun()

def page_users():
    head("Users and access", "Login accounts and sign-in history")
    t1, t2, t3 = st.tabs(["Accounts", "Add user", "Sign-in log"])
    me = st.session_state.user["id"]
    with t1:
        u = df("""SELECT u.id, u.username, u.full_name, u.role, u.active, u.created,
                         g.code guard_code, g.name guard_name
                  FROM users u LEFT JOIN guards g ON g.id=u.guard_id
                  ORDER BY u.username""")
        st.dataframe(u.drop(columns="id"), use_container_width=True, hide_index=True)
        opts = {r.username: r.id for r in u.itertuples()}
        pick = st.selectbox("Manage account", list(opts))
        uid = opts[pick]
        c1, c2, c3 = st.columns(3)
        with c1:
            current_role = u[u.id == uid].role.iloc[0]
            role_options = ["admin", "supervisor", "guard"]
            role = st.selectbox("Role", role_options, index=role_options.index(current_role))
            guard_lookup = guard_options(False)
            guard_id = None
            if role == "guard":
                guard_name = st.selectbox(
                    "Linked guard",
                    list(guard_lookup) if guard_lookup else ["No guards available"],
                )
                guard_id = guard_lookup.get(guard_name)
            if st.button("Update role"):
                if uid == me: st.error("You cannot change your own role.")
                elif role == "guard" and guard_id is None:
                    st.error("Link this guard account to a guard record.")
                else:
                    run("UPDATE users SET role=?, guard_id=? WHERE id=?", (role, guard_id, uid))
                    st.rerun()
        with c2:
            npw = st.text_input("New password", type="password")
            if st.button("Reset password"):
                if len(npw) < 8: st.error("Use at least 8 characters.")
                else: run("UPDATE users SET password=? WHERE id=?", (hash_pw(npw), uid)); st.success("Password reset.")
        with c3:
            if st.button("Enable / disable"):
                if uid == me: st.error("You cannot disable yourself.")
                else: run("UPDATE users SET active=1-active WHERE id=?", (uid,)); st.rerun()
            if st.button("Delete account"):
                if uid == me: st.error("You cannot delete yourself.")
                else: run("DELETE FROM users WHERE id=?", (uid,)); st.rerun()
    with t2:
        with st.form("add_user", clear_on_submit=True):
            un = st.text_input("Username *")
            fn = st.text_input("Full name")
            pw = st.text_input("Temporary password * (8+ characters)", type="password")
            ro = st.selectbox("Role", ["supervisor", "admin", "guard"])
            guard_lookup = guard_options(False)
            guard_name = st.selectbox(
                "Linked guard (required for guard role)",
                list(guard_lookup) if guard_lookup else ["No guards available"],
            )
            if st.form_submit_button("Create user", type="primary"):
                if not un.strip() or len(pw) < 8:
                    st.error("Username and a password of 8+ characters are required.")
                else:
                    try:
                        guard_id = guard_lookup.get(guard_name) if ro == "guard" else None
                        if ro == "guard" and guard_id is None:
                            st.error("Select a guard record for this guard login.")
                        else:
                            run("""INSERT INTO users(username,full_name,password,role,created,guard_id)
                                   VALUES(?,?,?,?,?,?)""",
                                (un.strip().lower(), fn, hash_pw(pw), ro,
                                 datetime.now().isoformat(timespec="seconds"), guard_id))
                            st.success("User created.")
                    except sqlite3.IntegrityError:
                        st.error("That username is taken.")
    with t3:
        st.dataframe(df("SELECT ts, username, CASE success WHEN 1 THEN 'Success' ELSE 'Failed' END result FROM login_log ORDER BY id DESC LIMIT 200"),
                     use_container_width=True, hide_index=True)

def seed_demo():
    if q("SELECT 1 FROM guards LIMIT 1"):
        return False
    sites = [("Orchid Business Park", "Plot 12, Business District", 19.1197, 72.8464, 200),
             ("Lakeview Mall", "Main Road", 19.2183, 72.9781, 250), ("Harbor Warehouse", "Dock Road", 18.9500, 72.8400, 150)]
    ids = []
    for s in sites:
        try: ids.append(run("INSERT INTO sites(name,address,lat,lon,radius) VALUES(?,?,?,?,?)", s))
        except sqlite3.IntegrityError: ids.append(q("SELECT id FROM sites WHERE name=?", (s[0],), one=True)["id"])
    names = ["Ravi Kumar", "Suresh Patil", "Amit Singh", "Deepak Yadav", "Manoj Shinde", "Sanjay More",
             "Vikram Jadhav", "Rahul Gaikwad", "Anil Pawar", "Imran Shaikh", "Prakash Nair", "Dinesh Rao"]
    shifts = [("08:00", "16:00"), ("16:00", "23:59"), ("06:00", "14:00")]
    now = datetime.now()
    for i, n in enumerate(names):
        ss, se = shifts[i % 3]
        gid = run("INSERT INTO guards(name,phone,address,dob,emergency,site_id,shift_start,shift_end,joined) VALUES(?,?,?,?,?,?,?,?,?)",
                  (n, f"98{random.randint(10000000, 99999999)}", "Demo address", "1990-05-12", "Family contact", ids[i % 3], ss, se, "2024-01-01"))
        run("UPDATE guards SET code=? WHERE id=?", (f"SG-{gid:04d}", gid))
        s = sites[i % 3]
        for back in range(14, -1, -1):
            day = date.today() - timedelta(days=back)
            start = datetime.combine(day, datetime.strptime(ss, "%H:%M").time())
            r = random.random()
            if r > 0.96: continue
            if r > 0.92:
                run("INSERT INTO attendance(guard_id,day,status) VALUES(?,?,'Leave')", (gid, day.isoformat())); continue
            late = r > 0.82
            cin = start + timedelta(minutes=random.randint(20, 60) if late else random.randint(-8, 10))
            if back == 0 and cin > now: continue
            cout = None if back == 0 else start + timedelta(hours=8, minutes=random.randint(0, 20))
            run("INSERT INTO attendance(guard_id,day,check_in,check_out,status,lat,lon,in_fence) VALUES(?,?,?,?,?,?,?,1)",
                (gid, day.isoformat(), cin.isoformat(timespec="seconds"), cout.isoformat(timespec="seconds") if cout else None,
                 "Late" if late else "Present", s[2], s[3]))
            if back <= 1:
                for k in range(8):
                    log_ping(gid, s[2] + random.uniform(-.0008, .0008) + k * 1e-5, s[3] + random.uniform(-.0008, .0008), cin + timedelta(minutes=45 * k))
    return True

def page_settings():
    head("Settings", "Your account and data tools")
    st.subheader("Change password")
    with st.form("pw"):
        old = st.text_input("Current password", type="password")
        new = st.text_input("New password (8+ characters)", type="password")
        if st.form_submit_button("Update password", type="primary"):
            row = q("SELECT password FROM users WHERE id=?", (st.session_state.user["id"],), one=True)
            if not check_pw(old, row["password"]): st.error("Current password is incorrect.")
            elif len(new) < 8: st.error("Use at least 8 characters.")
            else: run("UPDATE users SET password=? WHERE id=?", (hash_pw(new), st.session_state.user["id"])); st.success("Password updated.")
    if is_admin():
        st.subheader("Data tools")
        c1, c2 = st.columns(2)
        if c1.button("Load demo data (only works on an empty guard list)"):
            st.success("Demo data loaded.") if seed_demo() else st.warning("Guards already exist; demo data was not loaded.")
        with open(DB, "rb") as f:
            c2.download_button("Download database backup", f.read(), "guardpost_backup.db")

def page_guard_attendance():
    gid = st.session_state.user.get("guard_id")
    guard = q("SELECT g.*, s.name site_name FROM guards g LEFT JOIN sites s ON s.id=g.site_id WHERE g.id=?", (gid,), one=True) if gid else None
    if not guard:
        st.error("This account is not linked to an active guard record.")
        return
    if guard["status"] != "Active":
        st.error("Your guard account is inactive.")
        return

    head("My attendance", "Check in and check out using this phone")
    st.markdown(
        f"<div class='card'><b>{guard['name']}</b><br>"
        f"<span class='page-sub'>{guard['code']} · {guard['site_name'] or 'No site assigned'} "
        f"· Shift {guard['shift_start']}–{guard['shift_end']}</span></div>",
        unsafe_allow_html=True,
    )

    today = date.today().isoformat()
    attendance = q(
        "SELECT * FROM attendance WHERE guard_id=? AND day=?",
        (gid, today),
        one=True,
    )

    if attendance:
        st.success(
            f"Today's status: {attendance['status']} · "
            f"In: {hhmm(attendance['check_in'])} · Out: {hhmm(attendance['check_out'])}"
        )
    else:
        st.info("No attendance marked for today.")

    st.caption("Location is required. Allow browser location permission on this device.")
    location = streamlit_geolocation()
    coordinates_ready = isinstance(location, dict) and valid_location(
        location.get("latitude"), location.get("longitude")
    )

    if coordinates_ready:
        lat = float(location["latitude"])
        lon = float(location["longitude"])
        accuracy = location.get("accuracy")
        st.success(
            f"Location shared: {lat:.6f}, {lon:.6f}"
            + (f" · accuracy ±{float(accuracy):.0f} m" if accuracy is not None else "")
        )
    else:
        lat, lon, accuracy = None, None, None
        st.warning("Tap the location button and allow location access before marking attendance.")

    check_in_disabled = not coordinates_ready or bool(attendance and attendance["check_in"])
    check_out_disabled = not coordinates_ready or not (
        attendance and attendance["check_in"] and not attendance["check_out"]
    )
    c1, c2, _ = st.columns([1, 1, 2])
    with c1:
        if st.button("Check in", type="primary", use_container_width=True, disabled=check_in_disabled):
            try:
                ok, message = do_check_in(gid, lat, lon, accuracy)
                (st.success if ok else st.error)(message)
                if ok:
                    st.rerun()
            except (RuntimeError, ValueError, OSError, GoogleAPICallError, GoogleAuthError) as exc:
                st.error(f"Attendance was not recorded: {exc}")
    with c2:
        if st.button("Check out", use_container_width=True, disabled=check_out_disabled):
            try:
                ok, message = do_check_out(gid, lat, lon, accuracy)
                (st.success if ok else st.error)(message)
                if ok:
                    st.rerun()
            except (RuntimeError, ValueError, OSError, GoogleAPICallError, GoogleAuthError) as exc:
                st.error(f"Checkout was not recorded: {exc}")

PAGES = {"Dashboard": page_dashboard, "Guards": page_guards, "Attendance": page_attendance,
         "My attendance": page_guard_attendance, "Live tracking": page_tracking, "Sites": page_sites,
         "Users and access": page_users, "Settings": page_settings}

def main():
    init_db()
    st.markdown(CSS, unsafe_allow_html=True)
    if "user" not in st.session_state:
        login_page()
        return
    u = st.session_state.user
    if u["role"] == "guard":
        pages = ["My attendance", "Settings"]
    else:
        pages = [
            p for p in PAGES
            if p != "My attendance"
            and (p != "Users and access" or u["role"] == "admin")
        ]
    with st.sidebar:
        st.markdown(
            f"<div class='sidebar-brand'><div class='sidebar-brand-mark'>G</div>"
            f"<div><div class='sidebar-brand-name'>GuardPost</div>"
            f"<div class='sidebar-brand-role'>{u['name']} · {u['role'].title()}</div></div></div>",
            unsafe_allow_html=True,
        )
        choice = st.radio("Menu", pages, label_visibility="collapsed")
        st.write("")
        if st.button("Sign out", use_container_width=True):
            del st.session_state["user"]
            st.rerun()
    PAGES[choice]()

main()