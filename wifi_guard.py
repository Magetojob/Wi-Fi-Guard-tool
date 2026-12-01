import argparse
import datetime
import ipaddress
import json
import os
import re
import subprocess
from collections import defaultdict

SUSPICIOUS_PORTS = {
    21, 22, 23, 69, 135, 137, 138, 139, 445, 1433, 1434, 3306, 3389, 4444, 5555, 5900, 6667, 8080, 8443
}
COMMON_SAFE_PORTS = {53, 80, 123, 443, 853, 993, 995}
RISK_SERVICES = {"TermService", "WinRM", "TlntSvr", "sshd"}


def run_cmd(args, timeout=20):
    try:
        res = subprocess.run(args, capture_output=True, text=True, shell=False, timeout=timeout)
        return (res.stdout or "") + ("\n" + res.stderr if res.stderr else "")
    except Exception as exc:
        return f"[ERROR running {' '.join(args)}]: {exc}"


def parse_ps_json(ps_cmd):
    out = run_cmd(["powershell", "-NoProfile", "-Command", ps_cmd])
    try:
        data = json.loads(out)
        if isinstance(data, dict):
            return [data]
        return data if isinstance(data, list) else []
    except Exception:
        return []


def get_process_map():
    rows = parse_ps_json(
        "Get-CimInstance Win32_Process | "
        "Select-Object ProcessId,Name,ExecutablePath | ConvertTo-Json -Compress"
    )
    proc_map = {}
    for item in rows:
        pid = str(item.get("ProcessId", "")).strip()
        if pid:
            proc_map[pid] = {
                "name": item.get("Name") or "unknown",
                "path": item.get("ExecutablePath") or "",
            }

    if not proc_map:
        tl_out = run_cmd(["tasklist", "/FO", "CSV", "/NH"])
        for line in tl_out.splitlines():
            parts = [p.strip('"') for p in line.split('","')]
            if len(parts) >= 2 and parts[1].isdigit():
                proc_map[parts[1]] = {"name": parts[0], "path": ""}
    return proc_map


def get_running_services():
    rows = parse_ps_json(
        "Get-CimInstance Win32_Service -Filter \"State='Running'\" | "
        "Select-Object Name,DisplayName,ProcessId,StartMode,PathName | ConvertTo-Json -Compress"
    )
    services = []
    pid_to_services = defaultdict(list)
    for s in rows:
        pid = str(s.get("ProcessId", "")).strip()
        entry = {
            "name": s.get("Name") or "",
            "display_name": s.get("DisplayName") or "",
            "pid": pid,
            "start_mode": s.get("StartMode") or "",
            "path": s.get("PathName") or "",
        }
        services.append(entry)
        if pid and pid != "0":
            pid_to_services[pid].append(entry["name"])
    return services, pid_to_services


def get_wifi_info():
    out = run_cmd(["netsh", "wlan", "show", "interfaces"])
    info = {}
    for line in out.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            key = k.strip().lower()
            val = v.strip()
            if key in {"state", "ssid", "bssid", "network type", "radio type", "authentication", "cipher", "signal"}:
                info[key] = val
    return info


def get_nearby_ssids():
    out = run_cmd(["netsh", "wlan", "show", "networks", "mode=bssid"])
    networks = []
    current = {}
    for raw in out.splitlines():
        line = raw.strip()
        if line.startswith("SSID ") and ":" in line:
            if current:
                networks.append(current)
            _, val = line.split(":", 1)
            current = {"ssid": val.strip(), "bssids": []}
        elif line.startswith("BSSID ") and ":" in line and current:
            _, val = line.split(":", 1)
            current["bssids"].append(val.strip().lower())
        elif current and ":" in line:
            k, v = line.split(":", 1)
            key = k.strip().lower()
            if key in {"authentication", "encryption", "signal", "channel"}:
                current[key] = v.strip()
    if current:
        networks.append(current)
    return networks


def get_ip_and_dns_config():
    rows = parse_ps_json(
        "Get-NetIPConfiguration | "
        "Select-Object InterfaceAlias,IPv4Address,IPv4DefaultGateway,DNSServer | "
        "ConvertTo-Json -Compress"
    )
    cleaned = []
    for r in rows:
        alias = r.get("InterfaceAlias") or ""
        ipv4 = r.get("IPv4Address")
        if isinstance(ipv4, list):
            ipv4 = [x.get("IPAddress") if isinstance(x, dict) else str(x) for x in ipv4]
        elif isinstance(ipv4, dict):
            ipv4 = [ipv4.get("IPAddress") or str(ipv4)]
        elif ipv4:
            ipv4 = [str(ipv4)]
        else:
            ipv4 = []

        dns = r.get("DNSServer")
        if isinstance(dns, list):
            dns_ips = [x.get("ServerAddresses") if isinstance(x, dict) else str(x) for x in dns]
            flat_dns = []
            for item in dns_ips:
                if isinstance(item, list):
                    flat_dns.extend(str(i) for i in item)
                elif item:
                    flat_dns.append(str(item))
            dns = flat_dns
        elif isinstance(dns, dict):
            addrs = dns.get("ServerAddresses") or []
            dns = [str(i) for i in addrs] if isinstance(addrs, list) else [str(addrs)]
        else:
            dns = []

        if ipv4 or dns:
            cleaned.append({"interface": alias, "ipv4": ipv4, "dns": dns})
    return cleaned


def get_firewall_profiles():
    rows = parse_ps_json(
        "Get-NetFirewallProfile | "
        "Select-Object Name,Enabled,DefaultInboundAction | ConvertTo-Json -Compress"
    )
    return [
        {
            "name": p.get("Name"),
            "enabled": p.get("Enabled"),
            "inbound": p.get("DefaultInboundAction"),
        }
        for p in rows
    ]


def get_smb_shares():
    rows = parse_ps_json(
        "Get-SmbShare | Select-Object Name,Path,Description | ConvertTo-Json -Compress"
    )
    return [
        {
            "name": s.get("Name") or "",
            "path": s.get("Path") or "",
            "description": s.get("Description") or "",
        }
        for s in rows
    ]


def check_hosts_file():
    hosts_path = r"C:\Windows\System32\drivers\etc\hosts"
    custom_entries = []
    try:
        with open(hosts_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                stripped = line.split("#", 1)[0].strip()
                if not stripped:
                    continue
                parts = stripped.split()
                if len(parts) >= 2 and parts[1].lower() not in {"localhost", "localhost.localdomain"}:
                    custom_entries.append(stripped)
    except Exception as exc:
        custom_entries.append(f"[ERROR reading hosts]: {exc}")
    return custom_entries


def get_dns_cache():
    rows = parse_ps_json(
        "Get-DnsClientCache | Select-Object -First 40 Entry,Type,Data,TimeToLive | "
        "ConvertTo-Json -Compress"
    )
    return [
        {
            "entry": r.get("Entry") or "",
            "type": r.get("Type"),
            "data": r.get("Data") or "",
            "ttl": r.get("TimeToLive"),
        }
        for r in rows
    ]


def get_signature_status(exe_path):
    if not exe_path or not os.path.exists(exe_path):
        return "Unknown"
    safe_path = exe_path.replace("'", "''")
    out = run_cmd([
        "powershell", "-NoProfile", "-Command",
        f"(Get-AuthenticodeSignature -FilePath '{safe_path}').Status"
    ]).strip()
    return out.splitlines()[-1].strip() if out.strip() else "Unknown"


def get_gateway_ip():
    route_out = run_cmd(["route", "print", "0.0.0.0"])
    for line in route_out.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
            return parts[2]
    return None


def parse_arp_table():
    arp_out = run_cmd(["arp", "-a"])
    ip_to_macs = defaultdict(set)
    mac_to_ips = defaultdict(set)
    entries = []

    for line in arp_out.splitlines():
        match = re.search(
            r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\w+)",
            line,
        )
        if match:
            ip, mac, entry_type = match.group(1), match.group(2).lower(), match.group(3).lower()
            entries.append({"ip": ip, "mac": mac, "type": entry_type})
            ip_to_macs[ip].add(mac)

            if mac != "ff-ff-ff-ff-ff-ff" and not ip.endswith(".255") and ip != "255.255.255.255":
                mac_to_ips[mac].add(ip)

    return entries, ip_to_macs, mac_to_ips


def is_private_or_special(ip_str):
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.is_private or addr.is_loopback or addr.is_multicast or addr.is_reserved
    except ValueError:
        return True


def evaluate_external_connection(proc_name, proc_path, remote_port, sig_status):
    reasons = []
    lower_name = (proc_name or "").lower()
    lower_path = (proc_path or "").lower()

    if remote_port in SUSPICIOUS_PORTS:
        reasons.append(f"high-risk/unencrypted/remote port :{remote_port}")
    elif remote_port not in COMMON_SAFE_PORTS:
        reasons.append(f"non-standard port :{remote_port}")

    if lower_path and any(
        susp in lower_path for susp in ("\\temp\\", "\\appdata\\local\\temp\\", "\\downloads\\", "\\users\\public\\")
    ):
        reasons.append(f"running from temp/user download path ({proc_path})")

    if lower_name in {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe"}:
        reasons.append(f"script/LOLBin process ({proc_name}) making external connection")

    if sig_status and sig_status not in {"Valid", "Unknown"}:
        reasons.append(f"signature status: {sig_status}")

    return reasons


def parse_netstat(proc_map, pid_to_services):
    net_out = run_cmd(["netstat", "-ano"])
    listening = []
    external_conns = []
    lan_conns = []
    suspicious_conns = []
    sig_cache = {}

    for line in net_out.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[0].upper() not in ("TCP", "UDP"):
            continue

        proto = parts[0].upper()
        local_addr = parts[1]
        foreign_addr = parts[2]
        state = parts[3].upper() if len(parts) >= 5 and proto == "TCP" else ""
        pid = parts[-1] if parts[-1].isdigit() else "?"

        p_info = proc_map.get(pid, {"name": "unknown", "path": ""})
        proc_name = p_info["name"]
        proc_path = p_info["path"]
        svc_list = pid_to_services.get(pid, [])

        if state == "LISTENING" and local_addr.startswith(("0.0.0.0:", "[::]:")):
            listening.append({
                "proto": proto,
                "local": local_addr,
                "pid": pid,
                "process": proc_name,
                "services": svc_list,
            })
        elif state == "ESTABLISHED":
            host, port_str = foreign_addr.rsplit(":", 1)
            host = host.strip("[]")
            try:
                rport = int(port_str)
            except ValueError:
                rport = 0

            try:
                addr = ipaddress.ip_address(host)
            except ValueError:
                continue

            if addr.is_private:
                lan_conns.append({
                    "proto": proto,
                    "local": local_addr,
                    "remote": foreign_addr,
                    "pid": pid,
                    "process": proc_name,
                    "services": svc_list,
                })
            elif not is_private_or_special(host):
                if proc_path not in sig_cache:
                    sig_cache[proc_path] = get_signature_status(proc_path)
                sig_status = sig_cache[proc_path]

                conn = {
                    "proto": proto,
                    "local": local_addr,
                    "remote": foreign_addr,
                    "remote_ip": host,
                    "remote_port": rport,
                    "pid": pid,
                    "process": proc_name,
                    "path": proc_path,
                    "signature": sig_status,
                    "services": svc_list,
                }
                external_conns.append(conn)
                reasons = evaluate_external_connection(proc_name, proc_path, rport, sig_status)
                if reasons:
                    suspicious_conns.append({**conn, "reasons": reasons})

    return listening, external_conns, lan_conns, suspicious_conns


def build_snapshot():
    proc_map = get_process_map()
    services, pid_to_services = get_running_services()
    wifi_info = get_wifi_info()
    nearby_ssids = get_nearby_ssids()
    ip_dns_cfg = get_ip_and_dns_config()
    firewall = get_firewall_profiles()
    smb_shares = get_smb_shares()
    hosts_custom = check_hosts_file()
    dns_cache = get_dns_cache()
    gateway = get_gateway_ip()
    arp_entries, ip_to_macs, mac_to_ips = parse_arp_table()
    listening, external_conns, lan_conns, suspicious_conns = parse_netstat(proc_map, pid_to_services)

    alerts = []
    for ip, macs in ip_to_macs.items():
        if len(macs) > 1:
            alerts.append(f"[ALERT] Duplicate MACs for IP {ip}: {', '.join(sorted(macs))} (possible ARP spoofing)")
    for mac, ips in mac_to_ips.items():
        if len(ips) > 1:
            alerts.append(f"[WARN] MAC {mac} mapped to multiple IPs: {', '.join(sorted(ips))}")

    auth = (wifi_info.get("authentication") or "").upper()
    if auth and "WPA3" not in auth and "WPA2" not in auth:
        if any(weak in auth for weak in ("OPEN", "WEP", "WPA-PSK", "WPA2-PERSONAL", "WPA")):
            alerts.append(f"[WARN] Weak or open Wi-Fi authentication detected: {wifi_info.get('authentication')}")

    for fp in firewall:
        if fp.get("enabled") is False:
            alerts.append(f"[WARN] Windows Firewall profile '{fp.get('name')}' is OFF")

    for svc in services:
        if svc["name"] in RISK_SERVICES:
            alerts.append(f"[INFO] Risk/remote service running: {svc['name']} (PID {svc['pid']})")
        spath = (svc.get("path") or "").lower()
        if any(susp in spath for susp in ("\\temp\\", "\\appdata\\", "\\downloads\\", "\\users\\public\\")):
            alerts.append(f"[WARN] Service '{svc['name']}' runs from non-standard path: {svc.get('path')}")

    if hosts_custom:
        alerts.append(f"[INFO] Custom hosts file entries detected ({len(hosts_custom)}): {', '.join(hosts_custom[:5])}")

    non_admin_shares = [s["name"] for s in smb_shares if s["name"] not in {"ADMIN$", "C$", "IPC$"}]
    if non_admin_shares:
        alerts.append(f"[INFO] Custom SMB shares active: {', '.join(non_admin_shares)}")

    for sc in suspicious_conns:
        alerts.append(
            f"[SUSPICIOUS] {sc['process']} (PID {sc['pid']}) -> {sc['remote']} | Reasons: {', '.join(sc['reasons'])}"
        )

    gw_mac = ", ".join(sorted(ip_to_macs.get(gateway, set()))) if gateway else ""

    return {
        "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
        "gateway": gateway,
        "gateway_mac": gw_mac,
        "wifi": wifi_info,
        "nearby_ssids": nearby_ssids,
        "ip_dns_config": ip_dns_cfg,
        "firewall": firewall,
        "smb_shares": smb_shares,
        "hosts_custom": hosts_custom,
        "arp_count": len(arp_entries),
        "arp_entries": arp_entries,
        "listening": listening,
        "external_connections": external_conns,
        "lan_connections": lan_conns,
        "suspicious_connections": suspicious_conns,
        "running_services": services,
        "dns_cache": dns_cache,
        "alerts": alerts,
    }


def compare_snapshots(baseline, current):
    diffs = []
    if baseline.get("gateway_mac") and current.get("gateway_mac") and baseline["gateway_mac"] != current["gateway_mac"]:
        diffs.append(f"Gateway MAC changed: {baseline['gateway_mac']} -> {current['gateway_mac']}")

    base_ext = {(c["remote"], c["process"]) for c in baseline.get("external_connections", [])}
    curr_ext = {(c["remote"], c["process"]) for c in current.get("external_connections", [])}
    new_ext = sorted(curr_ext - base_ext)
    if new_ext:
        diffs.append(f"New external connections ({len(new_ext)}): " + ", ".join(f"{p}->{r}" for r, p in new_ext[:8]))

    base_lst = {(l["local"], l["process"]) for l in baseline.get("listening", [])}
    curr_lst = {(l["local"], l["process"]) for l in current.get("listening", [])}
    new_lst = sorted(curr_lst - base_lst)
    if new_lst:
        diffs.append(f"New listening sockets ({len(new_lst)}): " + ", ".join(f"{p}@{a}" for a, p in new_lst[:8]))

    base_svc = {s["name"] for s in baseline.get("running_services", [])}
    curr_svc = {s["name"] for s in current.get("running_services", [])}
    new_svc = sorted(curr_svc - base_svc)
    stopped_svc = sorted(base_svc - curr_svc)
    if new_svc:
        diffs.append(f"New running services ({len(new_svc)}): {', '.join(new_svc[:10])}")
    if stopped_svc:
        diffs.append(f"Stopped services ({len(stopped_svc)}): {', '.join(stopped_svc[:10])}")

    base_hosts = set(baseline.get("hosts_custom", []))
    curr_hosts = set(current.get("hosts_custom", []))
    if base_hosts != curr_hosts:
        diffs.append("Hosts file custom entries changed since baseline")

    return diffs


def build_report_lines(snap, diffs=None):
    lines = [
        f"Wi-Fi & Host Security Report ({snap['timestamp']})",
        f"Gateway: {snap.get('gateway') or 'N/A'} | Gateway MAC: {snap.get('gateway_mac') or 'N/A'}",
    ]
    if snap.get("wifi"):
        w = snap["wifi"]
        lines.append(
            f"Wi-Fi: SSID={w.get('ssid','?')} | Auth={w.get('authentication','?')} | "
            f"Cipher={w.get('cipher','?')} | Signal={w.get('signal','?')}"
        )
    if snap.get("ip_dns_config"):
        for cfg in snap["ip_dns_config"][:5]:
            lines.append(
                f"Adapter {cfg['interface']}: IP={','.join(cfg['ipv4']) or 'None'} | DNS={','.join(cfg['dns']) or 'None'}"
            )
    if snap.get("firewall"):
        fw_txt = ", ".join(f"{f['name']}={'ON' if f['enabled'] else 'OFF'}" for f in snap["firewall"])
        lines.append(f"Firewall: {fw_txt}")

    lines.append(
        f"Counts: ARP={snap['arp_count']} | Wildcard Listeners={len(snap['listening'])} | "
        f"External TCP={len(snap['external_connections'])} | LAN TCP={len(snap['lan_connections'])} | "
        f"Suspicious={len(snap['suspicious_connections'])} | Running Services={len(snap['running_services'])}"
    )

    lines.append("\n--- Alerts & Suspicious Activity ---")
    if snap["alerts"]:
        lines.extend(snap["alerts"])
    else:
        lines.append("[OK] No suspicious external connections or ARP/firewall alerts detected.")

    lines.append("\n--- Active External TCP Connections (With Process, Signature & Service) ---")
    for c in snap["external_connections"][:20]:
        svc = f" [svc: {','.join(c['services'])}]" if c["services"] else ""
        sig = f" [sig: {c.get('signature', 'Unknown')}]"
        lines.append(f"  {c['process']} (PID {c['pid']}){sig}{svc} -> {c['remote']}")

    lines.append("\n--- Active LAN TCP Connections ---")
    if snap["lan_connections"]:
        for lc in snap["lan_connections"][:15]:
            lines.append(f"  {lc['process']} (PID {lc['pid']}) | {lc['local']} -> {lc['remote']}")
    else:
        lines.append("  None")

    lines.append("\n--- Wildcard Listening Sockets ---")
    for l in snap["listening"][:20]:
        svc = f" [svc: {','.join(l['services'])}]" if l["services"] else ""
        lines.append(f"  {l['proto']} {l['local']} | {l['process']} (PID {l['pid']}){svc}")

    lines.append("\n--- SMB Shares & Hosts File Check ---")
    share_names = ", ".join(s["name"] for s in snap.get("smb_shares", [])) or "None"
    lines.append(f"  SMB Shares: {share_names}")
    lines.append(f"  Custom Hosts Entries: {len(snap.get('hosts_custom', []))}")
    for h in snap.get("hosts_custom", [])[:10]:
        lines.append(f"    {h}")

    lines.append("\n--- Nearby Wi-Fi Networks / BSSIDs ---")
    for net in snap.get("nearby_ssids", [])[:12]:
        bssids = ", ".join(net.get("bssids", [])[:4])
        lines.append(
            f"  SSID={net.get('ssid','?')} | Auth={net.get('authentication','?')} | "
            f"Ch={net.get('channel','?')} | BSSIDs={bssids or 'N/A'}"
        )

    lines.append("\n--- Running Windows Services (Sample) ---")
    for s in snap["running_services"][:25]:
        lines.append(f"  {s['name']} (PID {s['pid']}) - {s['display_name']}")

    lines.append("\n--- Recent DNS Cache Entries ---")
    for d in snap["dns_cache"][:15]:
        lines.append(f"  {d['entry']} -> {d['data']} (TTL {d['ttl']})")

    if diffs is not None:
        lines.append("\n--- Baseline Comparison ---")
        if diffs:
            lines.extend(f"[DIFF] {d}" for d in diffs)
        else:
            lines.append("[OK] No new external connections, listening sockets, service changes, or gateway MAC changes.")

    return lines


def export_pdf(lines, pdf_path):
    try:
        from fpdf import FPDF  # type: ignore

        pdf = FPDF(orientation="P", unit="mm", format="A4")
        pdf.set_margins(left=12, top=12, right=12)
        pdf.set_auto_page_break(auto=True, margin=12)
        pdf.add_page()
        pdf.set_font("Helvetica", size=9)

        usable_width = pdf.w - pdf.l_margin - pdf.r_margin
        for line in lines:
            safe_line = line.encode("latin-1", errors="replace").decode("latin-1")
            if not safe_line:
                pdf.ln(4)
                continue
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(w=usable_width, h=5, text=safe_line, new_x="LMARGIN", new_y="NEXT")

        pdf.output(pdf_path)
        return "fpdf2"
    except Exception as exc:
        raise RuntimeError(f"PDF export failed ({exc}). Install fpdf2 via: pip install fpdf2")


def main():
    parser = argparse.ArgumentParser(description="Windows Wi-Fi & Host Security Monitor")
    parser.add_argument("--save-baseline", default="baseline.json", help="Path to save JSON baseline snapshot")
    parser.add_argument("--compare-baseline", default="baseline.json", help="Path to JSON baseline to compare against")
    parser.add_argument("--no-compare", action="store_true", help="Skip comparing against baseline")
    parser.add_argument("--pdf", default="wifi_snapshot.pdf", help="Output PDF report filename")
    args = parser.parse_args()

    snap = build_snapshot()
    diffs = None
    if not args.no_compare and os.path.exists(args.compare_baseline):
        try:
            with open(args.compare_baseline, "r", encoding="utf-8") as f:
                base_snap = json.load(f)
            diffs = compare_snapshots(base_snap, snap)
        except Exception as exc:
            diffs = [f"Could not read baseline '{args.compare_baseline}': {exc}"]

    with open(args.save_baseline, "w", encoding="utf-8") as f:
        json.dump(snap, f, indent=2)

    lines = build_report_lines(snap, diffs=diffs)
    print("\n".join(lines))

    pdf_engine = export_pdf(lines, args.pdf)
    print(f"\n[SAVED] Baseline JSON -> {args.save_baseline}")
    print(f"[SAVED] PDF Report    -> {args.pdf} ({pdf_engine})")


if __name__ == "__main__":
    main()