"""Dashboard page."""
import random, sqlite3
from datetime import date, datetime, timedelta

import pandas as pd
import streamlit as st

from db import q, run, df, hash_pw, check_pw
from utils import (haversine, hhmm, is_admin, sites_map, guard_options, log_ping,
                        do_check_in, do_check_out, register, show_map)
from app import head, kpi

def render():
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
        pts = df("""SELECT g.name, s.name site, p.ts, p.lat, p.lon FROM pings p JOIN guards g ON g.id=p.guard_id
                    LEFT JOIN sites s ON s.id=g.site_id WHERE p.id IN (SELECT MAX(id) FROM pings GROUP BY guard_id)""")
        show_map(pts, sites=df("SELECT name, lat, lon, radius FROM sites WHERE lat IS NOT NULL"))
    with b:
        st.subheader("Last 14 days")
        t = df("SELECT day, SUM(status='Present') Present, SUM(status='Late') Late FROM attendance WHERE day>=? GROUP BY day ORDER BY day",
               ((date.today() - timedelta(days=13)).isoformat(),))
        if len(t):
            st.bar_chart(t.set_index("day"), color=["#0F766E", "#D97706"], height=300)
        else:
            st.info("No attendance recorded yet. Mark attendance or load demo data in Settings.")
    st.subheader("Today's register")
    st.dataframe(r[["code", "name", "site", "shift", "status", "In", "Out", "On site"]], hide_index=True)

