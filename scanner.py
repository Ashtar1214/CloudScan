import subprocess
import tempfile
import os
import re
import json
import sys
import requests
import xml.etree.ElementTree as ET

def log(msg):
    sys.stderr.write(f"[SCANNER] {msg}\n")
    sys.stderr.flush()

def run_advanced_scan_sync(target, scan_type="quick", ports="1-1000", detect_tech=False):
    log(f"Starting scan: target={target}, type={scan_type}, ports={ports}, detect_tech={detect_tech}")

    if not re.match(r'^[a-zA-Z0-9\.\-]+$', target):
        return {"error": "Invalid target format"}

    # Check reachability via HTTP/HTTPS (for tech detection)
    is_web_reachable = False
    web_response = None
    try:
        web_response = requests.get(f"http://{target}", timeout=5)
        if web_response.status_code < 500:
            is_web_reachable = True
    except:
        try:
            web_response = requests.get(f"https://{target}", timeout=5)
            if web_response.status_code < 500:
                is_web_reachable = True
        except:
            pass

    # Build nmap command with -Pn
    if scan_type == "quick":
        cmd = ["nmap", "-sT", "-Pn", "-F", "-T4", target]
    else:
        cmd = ["nmap"]
        if scan_type == "udp":
            cmd.append("-sU")
        else:
            cmd.append("-sT")
        cmd.extend(["-Pn", "-p", ports, "-T4", target])

    log(f"Running command: {' '.join(cmd)}")

    with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as tmp:
        xml_output = tmp.name
    cmd.extend(["-oX", xml_output])

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
        log(f"Nmap return code: {proc.returncode}")
        if proc.stderr:
            log(f"Nmap stderr: {proc.stderr[:500]}")
    except subprocess.TimeoutExpired:
        log("Nmap timed out")
        return {"error": "Scan timed out after 90s. Try Quick Scan or smaller port range."}
    except Exception as e:
        log(f"Subprocess error: {str(e)}")
        return {"error": f"Subprocess error: {str(e)}"}

    result = parse_nmap_output(xml_output, target)

    # Override status if web is reachable
    if result.get("status") == "down" and is_web_reachable:
        result["status"] = "up"

    # Technology detection (use HTTP response if whatweb fails)
    if detect_tech and result.get("status") == "up":
        tech = detect_technologies(target, web_response)
        result["technologies"] = tech
    else:
        result["technologies"] = None

    log(f"Final result: status={result['status']}, open_ports={result['summary']['open']}, filtered_ports={result['summary']['filtered']}")
    return result

def parse_nmap_output(xml_output, target):
    if not os.path.exists(xml_output):
        return {"error": "Nmap failed. Check if target is reachable."}
    try:
        with open(xml_output, 'r', encoding='utf-8') as f:
            xml_content = f.read()
        os.unlink(xml_output)
        if not xml_content.strip():
            return {"error": "Empty output. Host may be down or filtered."}
        root = ET.fromstring(xml_content)
        return parse_nmap_xml(root, target)
    except ET.ParseError as e:
        log(f"XML parse error: {str(e)}")
        return {"error": f"XML error: {str(e)}"}
    except Exception as e:
        log(f"Unexpected error: {str(e)}")
        return {"error": f"Unexpected: {str(e)}"}

def parse_nmap_xml(root, target):
    result = {
        "target": target,
        "status": "unknown",
        "scan_time": "",
        "ports": [],
        "summary": {"open": 0, "filtered": 0, "closed": 0, "total_scanned": 0},
        "explanations": {}
    }

    hosts = root.findall("host")
    if not hosts:
        result["status"] = "down"
        return result

    host_elem = hosts[0]
    status_elem = host_elem.find("status")
    if status_elem is not None:
        result["status"] = status_elem.get("state", "unknown")

    for port_elem in host_elem.findall("ports/port"):
        port_id = int(port_elem.get("portid"))
        protocol = port_elem.get("protocol")
        state_elem = port_elem.find("state")
        state = state_elem.get("state") if state_elem is not None else "unknown"
        service_elem = port_elem.find("service")
        service_name = service_elem.get("name") if service_elem is not None else "unknown"
        product = service_elem.get("product") if service_elem is not None else ""
        version = service_elem.get("version") if service_elem is not None else ""
        extra = service_elem.get("extrainfo") if service_elem is not None else ""

        port_info = {
            "port": port_id,
            "protocol": protocol,
            "state": state,
            "service": service_name,
            "product": product,
            "version": version,
            "extra": extra
        }
        result["ports"].append(port_info)

        # Provide explanation even for filtered/closed?
        explanation = get_port_explanation(port_id, service_name)
        result["explanations"][f"{port_id}/{protocol}"] = explanation

        result["summary"]["total_scanned"] += 1
        if state == "open":
            result["summary"]["open"] += 1
        elif state == "filtered":
            result["summary"]["filtered"] += 1
        elif state == "closed":
            result["summary"]["closed"] += 1

    return result

def detect_technologies(target, web_response=None):
    tech = {"web_server": None, "language": None, "cms": None, "frameworks": []}
    if not target.startswith(("http://", "https://")):
        url = "http://" + target
    else:
        url = target

    # Method 1: try whatweb (if installed)
    try:
        cmd = ["whatweb", "--json", url]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        if result.returncode == 0 and result.stdout:
            data = json.loads(result.stdout)
            if data and isinstance(data, list) and len(data) > 0:
                plugins = data[0].get("plugins", {})
                for name, info in plugins.items():
                    name_lower = name.lower()
                    version = info.get('version', [''])[0] if info.get('version') else ''
                    if any(x in name_lower for x in ("server","nginx","apache","iis")):
                        tech["web_server"] = f"{name} {version}".strip()
                    elif "php" in name_lower:
                        tech["language"] = f"PHP {version}".strip()
                    elif "asp" in name_lower:
                        tech["language"] = "ASP.NET"
                    elif "node" in name_lower:
                        tech["language"] = "Node.js"
                    elif "wordpress" in name_lower:
                        tech["cms"] = f"WordPress {version}".strip()
                    elif "joomla" in name_lower:
                        tech["cms"] = f"Joomla {version}".strip()
                    elif "drupal" in name_lower:
                        tech["cms"] = f"Drupal {version}".strip()
                    elif name_lower in ("laravel","django","react"):
                        tech["frameworks"].append(name)
                return tech
    except Exception:
        pass

    # Method 2: fallback using response headers
    if web_response is None:
        try:
            web_response = requests.get(url, timeout=5, allow_redirects=True)
        except:
            pass
    if web_response:
        # Server header
        server = web_response.headers.get("Server", "")
        if server:
            tech["web_server"] = server
        # X-Powered-By
        powered = web_response.headers.get("X-Powered-By", "")
        if "PHP" in powered:
            tech["language"] = "PHP"
        elif "ASP" in powered:
            tech["language"] = "ASP.NET"
        # Content-Type
        content_type = web_response.headers.get("Content-Type", "")
        if "php" in content_type:
            tech["language"] = "PHP"
        # HTML meta generators
        html = web_response.text.lower()
        if "wordpress" in html:
            tech["cms"] = "WordPress (detected via HTML)"
        elif "joomla" in html:
            tech["cms"] = "Joomla"
        elif "drupal" in html:
            tech["cms"] = "Drupal"
    return tech

def get_port_explanation(port, service):
    common = {
        21: "FTP – File Transfer Protocol (unencrypted)",
        22: "SSH – Secure Shell for remote access",
        23: "Telnet – Insecure remote access",
        25: "SMTP – Email sending",
        53: "DNS – Domain Name System",
        80: "HTTP – Web server (unencrypted)",
        110: "POP3 – Email retrieval",
        143: "IMAP – Email retrieval",
        443: "HTTPS – Secure web server",
        3306: "MySQL – Database",
        3389: "RDP – Remote Desktop",
        5432: "PostgreSQL – Database",
        8080: "HTTP alternate – web proxy/application server"
    }
    return common.get(port, f"Port {port} open with service '{service}'.")