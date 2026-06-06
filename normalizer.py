import re

def parse_subfinder(output):
    results = []
    for line in output.splitlines():
        line = line.strip()
        if "." in line and " " not in line and len(line) > 3:
            results.append({"type": "subdomain", "value": line})
    return results

def parse_nmap(output):
    findings = []
    for line in output.splitlines():
        if "/tcp" in line and "open" in line:
            parts = line.split()
            try:
                port = int(parts[0].split("/")[0])
                service = parts[2] if len(parts) > 2 else "unknown"
                version = " ".join(parts[3:]) if len(parts) > 3 else ""
                findings.append({
                    "type": "port",
                    "port": port,
                    "service": service,
                    "version": version,
                    "state": "open"
                })
            except Exception:
                continue
    return findings

def parse_nikto(output):
    results = []
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("+") and "OSVDB" not in line and len(line) > 5:
            results.append({
                "type": "finding",
                "issue": line.lstrip("+ ").strip()
            })
    return results

def parse_whatweb(output):
    results = []
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        matches = re.findall(r"(\w[\w\-\.]+)\[([^\]]+)\]", line)
        for name, value in matches:
            results.append({
                "type": "technology",
                "name": name,
                "value": value
            })
    return results if results else [{"type": "technology", "name": "info", "value": output[:500]}]

def parse_ffuf(output):
    results = []
    for line in output.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("["):
            continue
        status_match = re.search(r"Status:\s*(\d+)", line)
        size_match = re.search(r"Size:\s*(\d+)", line)
        url_match = re.search(r"^(\S+)", line)
        if status_match and url_match:
            try:
                results.append({
                    "type": "endpoint",
                    "url": url_match.group(1),
                    "status": int(status_match.group(1)),
                    "length": int(size_match.group(1)) if size_match else 0
                })
            except Exception:
                continue
    return results

def normalize(tool, output):
    if not output or output.strip() == "":
        return [{"type": "raw", "value": "No output"}]
    parsers = {
        "subfinder": parse_subfinder,
        "nmap": parse_nmap,
        "nikto": parse_nikto,
        "whatweb": parse_whatweb,
        "ffuf": parse_ffuf
    }
    parser = parsers.get(tool)
    if not parser:
        return [{"type": "raw", "value": output[:500]}]
    try:
        results = parser(output)
        return results if results else [{"type": "raw", "value": output[:500]}]
    except Exception:
        return [{"type": "raw", "value": output[:500]}]