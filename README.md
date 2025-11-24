# PortSniffer-port.py

"""
PortSniffer GUI — Professional Streamlit App
A clean, single-file Streamlit application for scanning ports (1-65535 or custom range)
and doing a basic vulnerability check against known risky services.

Usage:
    pip install streamlit pandas
    streamlit run portsniffer_gui.py

Features:
- Target validation (IP or domain)
- Selectable port range and timeout
- Concurrent port scanning (ThreadPoolExecutor)
- Progress bar and live results table
- Risk classification for known ports (FTP, Telnet, SMB, RDP...)
- Export scan results to CSV
- Demo-friendly, polished UI ready for classroom presentation

IMPORTANT: Use only on systems/networks you are authorized to scan. 
This is an educational tool.

Author: ChatGPT — Educational demo
"""

import socket
import concurrent.futures
import pandas as pd
import streamlit as st
from datetime import datetime
from typing import List, Dict, Tuple
import ipaddress

# --------------------- Configuration / Known risks ---------------------
RISKY_PORTS = {
    21: ("FTP", "Unencrypted — credentials can be intercepted"),
    23: ("Telnet", "Insecure remote shell — plaintext traffic"),
    25: ("SMTP", "Misconfigured mail servers can be abused"),
    80: ("HTTP", "Unencrypted web traffic (use HTTPS)"),
    110: ("POP3", "Plaintext email retrieval"),
    139: ("NetBIOS", "File share information leakage"),
    445: ("SMB", "Common target for ransomware and worms"),
    3389: ("RDP", "Remote Desktop — brute-force risk"),
}

# --------------------- Helper functions ---------------------

def validate_target(target: str) -> Tuple[bool, str]:
    """Return (is_valid, resolved_ip_or_error_msg)"""
    target = target.strip()
    if not target:
        return False, "Empty target"
    # Try direct IP
    try:
        ip = ipaddress.ip_address(target)
        return True, str(ip)
    except Exception:
        pass
    # Try DNS resolution
    try:
        ip = socket.gethostbyname(target)
        return True, ip
    except Exception as e:
        return False, f"DNS resolution failed: {e}"


def scan_port(ip: str, port: int, timeout: float) -> Tuple[int, bool, str]:
    """Try to connect to (ip, port). Return (port, is_open, service_or_empty)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        result = s.connect_ex((ip, port))
        if result == 0:
            service = RISKY_PORTS.get(port, ("Unknown", ""))[0]
            return port, True, service
        else:
            return port, False, ""
    except Exception:
        return port, False, ""
    finally:
        try:
            s.close()
        except Exception:
            pass


def run_scan(ip: str, ports: List[int], timeout: float, workers: int, progress_callback=None) -> List[Dict]:
    """Run concurrent scan and optionally call progress_callback(checked, total)."""
    results = []
    total = len(ports)
    checked = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(scan_port, ip, p, timeout): p for p in ports}
        for fut in concurrent.futures.as_completed(futures):
            p = futures[fut]
            try:
                port, is_open, service = fut.result()
            except Exception:
                port, is_open, service = p, False, ""
            checked += 1
            if progress_callback:
                progress_callback(checked, total)
            results.append({
                "port": port,
                "open": is_open,
                "service": service,
                "risk": classify_risk(port, is_open),
            })
    # sort results by port number
    results.sort(key=lambda r: r['port'])
    return results


def classify_risk(port: int, is_open: bool) -> str:
    if not is_open:
        return "None"
    if port in RISKY_PORTS:
        return "High"
    # common ephemeral or well-known but benign can be Medium
    if 1024 <= port <= 49151:
        return "Medium"
    return "Low"


# --------------------- Streamlit UI ---------------------

st.set_page_config(page_title="PortSniffer — Professional", layout="wide")
st.title("🕵️ PortSniffer — Professional Network Port Scanner")
st.markdown(
    "A clean educational scanner that finds open ports and highlights potentially risky services."
)

with st.sidebar:
    st.header("Scan settings")
    target_input = st.text_input("Target (IP or domain)", value="127.0.0.1")
    port_range = st.text_input("Port range (single, comma, or hyphen)", value="1-1024")
    timeout = st.number_input("Timeout (seconds)", min_value=0.1, max_value=5.0, value=0.5, step=0.1)
    workers = st.slider("Worker threads", min_value=10, max_value=200, value=100)
    run_button = st.button("Start Scan")

st.info("Use only on systems you have permission to scan. Misuse is against college policy and law.")

# parse port range helper

def parse_ports(text: str) -> List[int]:
    text = text.strip()
    if not text:
        return []
    ports = set()
    parts = [p.strip() for p in text.split(',') if p.strip()]
    for part in parts:
        if '-' in part:
            try:
                a, b = part.split('-', 1)
                a = int(a); b = int(b)
                if a > b:
                    a, b = b, a
                for x in range(max(1, a), min(65535, b) + 1):
                    ports.add(x)
            except Exception:
                continue
        else:
            try:
                v = int(part)
                if 1 <= v <= 65535:
                    ports.add(v)
            except Exception:
                continue
    return sorted(list(ports))


# Display known risky ports in a nice table
st.subheader("Known risky services")
risk_df = pd.DataFrame([
    {"port": p, "service": meta[0], "why": meta[1]} for p, meta in RISKY_PORTS.items()
])
st.table(risk_df)

# Results area
results_placeholder = st.empty()

if run_button:
    valid, resolved = validate_target(target_input)
    if not valid:
        st.error(f"Target invalid — {resolved}")
    else:
        ip = resolved
        ports = parse_ports(port_range)
        if not ports:
            st.error("No valid ports parsed. Use e.g. 1-1024 or 22,80,443")
        else:
            st.success(f"Target resolved: {target_input} → {ip}")
            start_time = datetime.now()
            progress_text = st.empty()
            pb = st.progress(0)

            def progress_cb(checked, total):
                pct = int((checked / total) * 100)
                pb.progress(pct)
                progress_text.text(f"Scanned {checked} / {total} ports")

            # Run scan (blocking) — but UI will update via callbacks
            with st.spinner("Scanning — this may take a while depending on range and workers..."):
                results = run_scan(ip, ports, timeout, workers, progress_callback=progress_cb)

            end_time = datetime.now()
            duration = (end_time - start_time).total_seconds()

            df = pd.DataFrame(results)
            if df.empty:
                st.warning("No ports scanned (unexpected).")
            else:
                # show summary
                open_count = int(df['open'].sum())
                st.metric(label="Open ports found", value=open_count, delta=f"in {duration:.1f}s")

                # style table for open ports
                open_df = df[df['open'] == True].copy()
                open_df['service'] = open_df['service'].replace({'': 'Unknown'})
                open_df['risk'] = open_df['risk']

                st.subheader("Open ports")
                if open_df.empty:
                    st.success("No open ports found in the selected range.")
                else:
                    st.dataframe(open_df[['port', 'service', 'risk']].reset_index(drop=True))

                st.subheader("Full scan results")
                # show full results
                st.dataframe(df.sort_values('port').reset_index(drop=True))

                # Download button
                csv = df.sort_values('port').to_csv(index=False).encode('utf-8')
                st.download_button("Download CSV report", data=csv, file_name=f"portsniffer_{target_input}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv")

                # tips and suggestions
                st.markdown("---")
                st.subheader("Interpretation & next steps (for demo)")
                st.markdown(
                    "* High risk: services like FTP/Telnet/SMB/RDP should be disabled or secured behind VPN/firewall.\n"
                    "* Medium risk: review service necessity and patch levels.\n"
                    "* Low/None: no immediate action but keep monitoring."
                )

                st.info("Demo tip: scan small ranges live (e.g., 20-100) to show progress, and save the CSV to present insights.")

else:
    st.write("Ready — configure scan settings in the left panel and click **Start Scan**.")

# ------------------ Footer Section ------------------
st.markdown(
    """
    <style>
        .footer {
            position: fixed;
            left: 0;
            bottom: 0;
            width: 100%;
            background: linear-gradient(90deg, #0f2027, #203a43, #2c5364);
            color: white;
            text-align: center;
            padding: 10px 0;
            font-size: 15px;
            font-family: 'Segoe UI', sans-serif;
            letter-spacing: 0.3px;
        }
        .footer a {
            color: #00c3ff;
            text-decoration: none;
            font-weight: bold;
        }
        .footer a:hover {
            color: #fff;
            text-decoration: underline;
        }
    </style>
    <div class="footer">
        Developed by Yuvraj Tyagi.
         <a href="https://github.com/LuciferJennifer07" target="_blank">Yuvraj Tyagi</a> | 
        <a href="https://in.linkedin.com/in/yuvraj-tyagi-486a0b306" target="_blank">LinkedIn</a> | 
        Contact: <a href="mailto:yuvrajtyagi34@gmail.com">yuvrajtyagi34@gmail.com</a>
    </div>
    """,
    unsafe_allow_html=True
)
