import streamlit as st, requests
import pandas as pd

API_BASE = "http://127.0.0.1:8000"

st.set_page_config(page_title="Cloud Security Dashboard", layout="wide")
st.title("☁️ Cloud Security Dashboard")

# =======================
# Session helpers
# =======================
if "token" not in st.session_state:
    st.session_state.token = None
if "auth_error" not in st.session_state:
    st.session_state.auth_error = ""

def auth_headers():
    if st.session_state.token:
        return {"Authorization": f"Bearer {st.session_state.token}"}
    return {}

# =======================
# Auth panel (left column)
# =======================
with st.sidebar:
    st.header("🔐 Authentication")

    if st.session_state.token:
        st.success("Logged in")
        with st.expander("Token", expanded=False):
            st.code(st.session_state.token, language="text")
        if st.button("Logout"):
            st.session_state.token = None
            st.success("Logged out")
            st.rerun()
    else:
        u = st.text_input("Username", value="demo")
        p = st.text_input("Password", value="demo123", type="password")
        if st.button("Login"):
            try:
                resp = requests.post(
                    f"{API_BASE}/auth/login",
                    data={"username": u, "password": p},
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    timeout=10,
                )
                if resp.status_code == 200:
                    st.session_state.token = resp.json().get("access_token")
                    st.session_state.auth_error = ""
                    st.success("Login successful")
                    st.rerun()
                else:
                    st.session_state.auth_error = f"Login failed: {resp.status_code} {resp.text}"
            except Exception as e:
                st.session_state.auth_error = f"Login error: {e}"
        if st.session_state.auth_error:
            st.error(st.session_state.auth_error)

st.divider()

# 🔄 Refresh button
top_cols = st.columns([1, 8])
with top_cols[0]:
    if st.button("🔄 Refresh data"):
        st.rerun()

# =======================
# Tabs
# =======================
tabs = st.tabs(["Findings", "Alerts"])

# ===== Findings =====
with tabs[0]:
    st.subheader("Security Findings")
    if not st.session_state.token:
        st.info("Please login to view findings.")
    else:
        try:
            r = requests.get(f"{API_BASE}/findings", headers=auth_headers(), timeout=10)
            if r.status_code == 401:
                st.error("Unauthorized. Please login again."); st.stop()
            data = r.json()
            df = pd.DataFrame(data)
            if df.empty:
                st.info("No findings yet.")
            else:
                # Severity badges
                badge = {"Critical": "🔴 Critical","High":"🟠 High","Medium":"🟡 Medium","Low":"🟢 Low"}
                if "severity" in df.columns:
                    df["severity_badge"] = df["severity"].map(badge).fillna(df.get("severity",""))

                # Filters
                col1, col2 = st.columns([1,2])
                with col1:
                    sev_opts = ["Critical","High","Medium","Low"]
                    sel = st.multiselect("Severity filter", sev_opts, default=sev_opts)
                    if "severity" in df.columns:
                        df = df[df["severity"].isin(sel)]
                with col2:
                    q = st.text_input("Search (service / description)", "")
                    if q:
                        ql = q.lower()
                        df = df[df.apply(lambda row: ql in str(row.get("service","")).lower() or ql in str(row.get("description","")).lower(), axis=1)]

                # Sort Critical->Low, newest first
                sev_order = {"Critical":3,"High":2,"Medium":1,"Low":0}
                if "severity" in df.columns:
                    df["_sev"] = df["severity"].map(sev_order).fillna(-1)
                    if "detected_at" in df.columns:
                        df = df.sort_values(["_sev","detected_at"], ascending=[False, False])
                    else:
                        df = df.sort_values(["_sev"], ascending=[False])
                    df = df.drop(columns=["_sev"])

                show = [c for c in ["id","severity_badge","service","description","detected_at"] if c in df.columns]
                st.dataframe(df[show], width='stretch', hide_index=True)
        except Exception as e:
            st.error(f"API error: {e}")

# ===== Alerts =====
with tabs[1]:
    st.subheader("Alerts")
    if not st.session_state.token:
        st.info("Please login to view alerts.")
    else:
        try:
            r = requests.get(f"{API_BASE}/alerts", headers=auth_headers(), timeout=10)
            if r.status_code == 401:
                st.error("Unauthorized. Please login again."); st.stop()
            adf = pd.DataFrame(r.json())
            if adf.empty:
                st.info("No alerts yet.")
            else:
                show = [c for c in ["id","message","created_at"] if c in adf.columns]
                st.dataframe(adf[show], width='stretch', hide_index=True)
        except Exception as e:
            st.error(f"API error: {e}")
