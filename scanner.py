import subprocess
import tempfile
import os
import re
import json
import requests
import xml.etree.ElementTree as ET

def run_advanced_scan_sync(target, scan_type="quick", ports="1-1000", detect_tech=False):
    if not re.match(r'^[a-zA-Z0-9\.\-]+$', target):
        return {"error": "Invalid target format"}

    # Quick scan (top 100 ports, fast)
    if scan_type == "quick":
        cmd = ["nmap", "-F", "-T4", target]
        result = run_nmap_and_parse(cmd, target)
    else:
        cmd = ["nmap"]
        technique_map = {
            "syn": "-sS", "connect": "-sT", "udp": "-sU",
            "ack": "-sA", "window": "-sW", "maimon": "-sM"
        }
        technique = technique_map.get(scan_type, "-sS")
        cmd.append(technique)
        cmd.extend(["-p", ports])
        cmd.append("-T4")

        with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as tmp:
            xml_output = tmp.name
        cmd.extend(["-oX", xml_output])
        cmd.append(target)

        try:
            subprocess.run(cmd, capture_output=True, text=True, timeout=90)
        except subprocess.TimeoutExpired:
            return {"error": "Scan timed out after 90s. Try Quick Scan or smaller port range."}
        except Exception as e:
            return {"error": f"Subprocess error: {str(e)}"}
        result = parse_nmap_output(xml_output, target)

    # Technology detection (if requested and host is up)
    if detect_tech and "error" not in result and result.get("status") == "up":
        tech = detect_technologies(target)
        result["technologies"] = tech
    else:
        result["technologies"] = None

    return result

def run_nmap_and_parse(cmd, target):
    with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as tmp:
        xml_output = tmp.name
    cmd.extend(["-oX", xml_output])
    try:
        subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except:
        pass
    return parse_nmap_output(xml_output, target)

def parse_nmap_output(xml_output, target):
    if not os.path.exists(xml_output):
        return {"error": "Nmap failed. Check if target is reachable."}
    try:
        with open(xml_output, 'r', encoding='utf-8') as f:
            xml_content = f.read()
        os.unlink(xml_output)
        if not xml_content.strip():
            return {"error": "Empty output. Host may be down."}
        root = ET.fromstring(xml_content)
        return parse_nmap_xml(root, target)
    except ET.ParseError as e:
        return {"error": f"XML error: {str(e)}"}
    except Exception as e:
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

def detect_technologies(target):
    """Use whatweb (fast) + fallback to HTTP headers."""
    tech = {"web_server": None, "language": None, "cms": None, "frameworks": []}
    # Ensure target has scheme
    if not target.startswith(("http://", "https://")):
        url = "http://" + target
    else:
        url = target

    # Try whatweb if available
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
                    if "server" in name_lower or "nginx" in name_lower or "apache" in name_lower or "iis" in name_lower:
                        tech["web_server"] = f"{name} {version}".strip()
                    elif "php" in name_lower:
                        tech["language"] = f"PHP {version}".strip()
                    elif "asp" in name_lower or "asp.net" in name_lower:
                        tech["language"] = "ASP.NET"
                    elif "node" in name_lower:
                        tech["language"] = "Node.js"
                    elif "wordpress" in name_lower:
                        tech["cms"] = f"WordPress {version}".strip()
                    elif "joomla" in name_lower:
                        tech["cms"] = f"Joomla {version}".strip()
                    elif "drupal" in name_lower:
                        tech["cms"] = f"Drupal {version}".strip()
                    elif "laravel" in name_lower:
                        tech["frameworks"].append("Laravel")
                    elif "django" in name_lower:
                        tech["frameworks"].append("Django")
                    elif "react" in name_lower:
                        tech["frameworks"].append("React")
    except Exception:
        # Fallback: try to get headers manually
        try:
            response = requests.get(url, timeout=10, allow_redirects=True)
            server = response.headers.get("Server", "")
            if server:
                tech["web_server"] = server
            # Simple language detection from headers or content
            content_type = response.headers.get("Content-Type", "")
            if "php" in content_type or ".php" in response.text[:500]:
                tech["language"] = "PHP"
            elif "aspx" in response.text[:500]:
                tech["language"] = "ASP.NET"
            elif response.headers.get("X-Powered-By"):
                tech["language"] = response.headers.get("X-Powered-By")
        except:
            pass

    # Clean up empty values
    for k in list(tech.keys()):
        if not tech[k]:
            tech[k] = None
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