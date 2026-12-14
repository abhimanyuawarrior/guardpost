"""Shared helpers: geo maths, attendance logic, register query, map."""
import math
from datetime import datetime, timedelta

import pandas as pd
import pydeck as pdk
import streamlit as st

from db import q, run, df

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

def do_check_in(gid, lat=None, lon=None, when=None):
    g = q("SELECT g.*, s.lat slat, s.lon slon, s.radius FROM guards g LEFT JOIN sites s ON s.id=g.site_id WHERE g.id=?", (gid,), one=True)
    when = when or datetime.now()
    day = when.date().isoformat()
    if q("SELECT 1 FROM attendance WHERE guard_id=? AND day=?", (gid, day)):
        return False, "A record already exists for this guard today."
    start = datetime.combine(when.date(), datetime.strptime(g["shift_start"], "%H:%M").time())
    status = "Late" if when > start + timedelta(minutes=15) else "Present"
    lat, lon = lat or g["slat"], lon or g["slon"]
    fence = 1
    if g["slat"] is not None and lat is not None:
        fence = int(haversine(lat, lon, g["slat"], g["slon"]) <= (g["radius"] or 150))
    run("INSERT INTO attendance(guard_id,day,check_in,status,lat,lon,in_fence) VALUES(?,?,?,?,?,?,?)",
        (gid, day, when.isoformat(timespec="seconds"), status, lat, lon, fence))
    if lat is not None:
        log_ping(gid, lat, lon, when)
    return True, f"Checked in as {status}." + ("" if fence else " Location is outside the site boundary.")

def do_check_out(gid):
    now = datetime.now()
    row = q("SELECT id FROM attendance WHERE guard_id=? AND day=? AND check_in IS NOT NULL AND check_out IS NULL",
            (gid, now.date().isoformat()), one=True)
    if not row:
        return False, "No open check-in found for today."
    run("UPDATE attendance SET check_out=? WHERE id=?", (now.isoformat(timespec="seconds"), row["id"]))
    return True, "Checked out."

def register(day):
    d = df("""SELECT g.id, g.code, g.name, COALESCE(s.name,'-') site, g.shift_start||' - '||g.shift_end shift,
              COALESCE(a.status,'Absent') status, a.check_in, a.check_out, a.in_fence
              FROM guards g LEFT JOIN sites s ON s.id=g.site_id
              LEFT JOIN attendance a ON a.guard_id=g.id AND a.day=? WHERE g.status='Active' ORDER BY g.name""", (day,))
    d["In"] = d["check_in"].map(hhmm)
    d["Out"] = d["check_out"].map(hhmm)
    d["On site"] = d["in_fence"].map(lambda v: "-" if pd.isna(v) else ("Yes" if v == 1 else "Outside"))
    return d

def show_map(points=None, path=None, sites=None, tip="{name}\n{ts}"):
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
    base = points if points is not None and len(points) else sites
    if base is None or not len(base):
        st.info("No locations to show yet.")
        return
    st.pydeck_chart(pdk.Deck(layers=layers, tooltip={"text": tip},
                             initial_view_state=pdk.ViewState(latitude=float(base["lat"].mean()),
                                                              longitude=float(base["lon"].mean()), zoom=12)))

