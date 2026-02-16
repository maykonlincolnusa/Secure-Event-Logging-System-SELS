import json
import os
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
import streamlit as st


DEFAULT_API_BASE_URL = os.getenv("SELS_API_BASE_URL", "http://localhost:8000")
TIMEOUT = 10.0


def _inject_css() -> None:
    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;700&family=IBM+Plex+Mono:wght@400;500&display=swap');

        .stApp {
            background: radial-gradient(1200px 600px at 10% -10%, #fee2e2 0%, rgba(254, 226, 226, 0) 60%),
                        radial-gradient(900px 500px at 100% 0%, #dcfce7 0%, rgba(220, 252, 231, 0) 55%),
                        linear-gradient(180deg, #f8fafc 0%, #eef2ff 100%);
            font-family: 'Space Grotesk', sans-serif;
        }

        .metric-card {
            border: 1px solid #cbd5e1;
            border-radius: 14px;
            padding: 14px;
            background: rgba(255, 255, 255, 0.75);
            backdrop-filter: blur(3px);
        }

        .metric-title {
            font-size: 12px;
            color: #334155;
            font-weight: 600;
            letter-spacing: .03em;
            text-transform: uppercase;
        }

        .metric-value {
            font-size: 30px;
            font-weight: 700;
            color: #0f172a;
            line-height: 1.1;
        }

        .metric-subtitle {
            font-size: 12px;
            color: #64748b;
            font-family: 'IBM Plex Mono', monospace;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _render_metric_card(title: str, value: str, subtitle: str) -> None:
    st.markdown(
        f"""
        <div class="metric-card">
          <div class="metric-title">{title}</div>
          <div class="metric-value">{value}</div>
          <div class="metric-subtitle">{subtitle}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def api_get(base_url: str, path: str, params: dict[str, Any] | None = None) -> Any:
    with httpx.Client(timeout=TIMEOUT) as client:
        response = client.get(f"{base_url}{path}", params=params)
        response.raise_for_status()
        return response.json()


def api_post(base_url: str, path: str, payload: dict[str, Any]) -> Any:
    with httpx.Client(timeout=TIMEOUT) as client:
        response = client.post(f"{base_url}{path}", json=payload)
        response.raise_for_status()
        return response.json()


def safe_get(base_url: str, path: str, params: dict[str, Any] | None = None) -> tuple[Any | None, str | None]:
    try:
        return api_get(base_url, path, params=params), None
    except Exception as exc:  # noqa: BLE001
        return None, str(exc)


def severity_distribution(events: list[dict[str, Any]]) -> Counter:
    return Counter(str(evt.get("severity", "UNKNOWN")).upper() for evt in events)


def recent_threats(events: list[dict[str, Any]], hours: int = 24) -> int:
    window_start = datetime.now(timezone.utc) - timedelta(hours=hours)
    count = 0
    for event in events:
        ts = event.get("timestamp")
        if not ts:
            continue
        try:
            event_time = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except ValueError:
            continue
        if event_time >= window_start and str(event.get("severity", "")).upper() in {"HIGH", "CRITICAL"}:
            count += 1
    return count


def render_overview(base_url: str, events_limit: int) -> None:
    health, health_err = safe_get(base_url, "/health")
    events, events_err = safe_get(base_url, "/v1/events", params={"limit": events_limit, "offset": 0})
    integrity, integrity_err = safe_get(base_url, "/v1/integrity/verify")
    compliance, compliance_err = safe_get(base_url, "/v1/reports/compliance")

    if health_err:
        st.error(f"API unavailable on `{base_url}`: {health_err}")
        st.stop()

    if events_err:
        st.warning(f"Could not load events: {events_err}")
        events = []
    if integrity_err:
        st.warning(f"Could not load integrity report: {integrity_err}")
        integrity = {"valid": False, "checked_events": 0, "issues": []}
    if compliance_err:
        st.warning(f"Could not load compliance report: {compliance_err}")
        compliance = {"total_events": 0, "by_source": {}, "by_type": {}, "by_severity": {}}

    dist = severity_distribution(events)
    high_critical = dist.get("HIGH", 0) + dist.get("CRITICAL", 0)
    recent_hc = recent_threats(events, hours=24)

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        _render_metric_card("System Health", "ONLINE", f"env={health.get('environment', 'unknown')}")
    with col2:
        _render_metric_card("Events Stored", str(compliance.get("total_events", 0)), "all time")
    with col3:
        _render_metric_card("High/Critical", str(high_critical), "current dataset")
    with col4:
        integrity_state = "VALID" if integrity.get("valid") else "BROKEN"
        _render_metric_card("Chain Integrity", integrity_state, f"24h threats={recent_hc}")

    st.markdown("### Integrity Status")
    if integrity.get("valid"):
        st.success(
            f"Chain is valid. Checked `{integrity.get('checked_events', 0)}` event(s) with no tamper evidence."
        )
    else:
        st.error(
            f"Chain has integrity issues. Checked `{integrity.get('checked_events', 0)}` event(s)."
        )
        st.dataframe(integrity.get("issues", []), use_container_width=True, hide_index=True)

    st.markdown("### Security Event Feed")
    if not events:
        st.info("No events found yet. Use the `Ingest Event` tab to create your first event.")
    else:
        rows = []
        for evt in events:
            rows.append(
                {
                    "timestamp": evt.get("timestamp"),
                    "severity": evt.get("severity"),
                    "source": evt.get("source"),
                    "type": evt.get("type"),
                    "actor": evt.get("actor"),
                    "message": evt.get("message"),
                    "event_id": evt.get("event_id"),
                }
            )
        st.dataframe(rows, use_container_width=True, hide_index=True)

    st.markdown("### Compliance Snapshot")
    c1, c2, c3 = st.columns(3)
    with c1:
        st.caption("By Severity")
        st.json(compliance.get("by_severity", {}))
    with c2:
        st.caption("By Type")
        st.json(compliance.get("by_type", {}))
    with c3:
        st.caption("By Source")
        st.json(compliance.get("by_source", {}))


def render_ingest_tab(base_url: str) -> None:
    st.markdown("### Ingest Security Event")
    st.caption("Create a new event directly from the dashboard.")

    with st.form("ingest_form", clear_on_submit=False):
        c1, c2, c3 = st.columns(3)
        with c1:
            source = st.text_input("source", value="auth-service")
        with c2:
            event_type = st.text_input("type", value="login")
        with c3:
            severity = st.selectbox("severity", options=["LOW", "MEDIUM", "HIGH", "CRITICAL"], index=2)

        actor = st.text_input("actor", value="user-001")
        message = st.text_area("message", value="Multiple failed login attempts detected", height=100)
        payload_raw = st.text_area(
            "payload (JSON)",
            value='{\n  "ip": "10.20.1.15",\n  "attempts": 6,\n  "device": "web"\n}',
            height=140,
        )
        submit = st.form_submit_button("Send Event")

        if submit:
            try:
                payload = json.loads(payload_raw) if payload_raw.strip() else {}
                event = {
                    "source": source,
                    "type": event_type,
                    "severity": severity,
                    "actor": actor,
                    "message": message,
                    "payload": payload,
                }
                result = api_post(base_url, "/v1/events", event)
                st.success("Event created successfully.")
                st.json(result)
            except json.JSONDecodeError as exc:
                st.error(f"Invalid JSON in payload: {exc}")
            except Exception as exc:  # noqa: BLE001
                st.error(f"Could not create event: {exc}")


def render_tamper_lab(base_url: str) -> None:
    st.markdown("### Tamper Detection Lab")
    st.caption("Use only for local security validation. Requires tamper endpoint enabled.")

    events, events_err = safe_get(base_url, "/v1/events", params={"limit": 200, "offset": 0})
    if events_err:
        st.error(f"Could not load events for lab: {events_err}")
        return
    if not events:
        st.info("No events available to tamper.")
        return

    event_options = {f"{evt.get('timestamp')} | {evt.get('event_id')}": evt.get("event_id") for evt in events}
    selected = st.selectbox("Choose event", list(event_options.keys()))
    new_message = st.text_input("Tampered message", value="ALTERED BY ATTACKER")

    if st.button("Tamper Event", type="primary"):
        event_id = event_options[selected]
        try:
            tamper_result = api_post(base_url, f"/v1/testing/tamper/{event_id}", {"message": new_message})
            verify_result = api_get(base_url, "/v1/integrity/verify")
            st.warning("Tamper simulation executed.")
            st.json(tamper_result)
            st.json(verify_result)
        except Exception as exc:  # noqa: BLE001
            st.error(f"Tamper simulation failed: {exc}")


def main() -> None:
    st.set_page_config(
        page_title="SELS Security Console",
        page_icon=":shield:",
        layout="wide",
    )
    _inject_css()

    st.title("SELS Security Console")
    st.caption("Monitor threats, detect tampering, and audit security events without cloud dependencies.")

    with st.sidebar:
        st.markdown("## Console Settings")
        api_base_url = st.text_input("API Base URL", value=DEFAULT_API_BASE_URL)
        events_limit = st.slider("Events to load", min_value=20, max_value=500, value=100, step=20)
        if st.button("Refresh Data"):
            st.rerun()

    tabs = st.tabs(["Overview", "Ingest Event", "Tamper Lab"])
    with tabs[0]:
        render_overview(api_base_url.rstrip("/"), events_limit=events_limit)
    with tabs[1]:
        render_ingest_tab(api_base_url.rstrip("/"))
    with tabs[2]:
        render_tamper_lab(api_base_url.rstrip("/"))


if __name__ == "__main__":
    main()

