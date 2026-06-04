import re

# -------------------------
# SUBFINDER
# -------------------------
def parse_subfinder(output):
    return [
        {"type": "subdomain", "value": line.strip()}
        for line in output.splitlines()
        if "." in line.strip()
    ]


# -------------------------
# NMAP
# -------------------------
def parse_nmap(output):
    findings = []

    for line in output.splitlines():
        if "/tcp" in line and "open" in line:
            parts = line.split()
            try:
                findings.append({
                    "type": "port",
                    "port": int(parts[0].split("/")[0]),
                    "service": parts[2] if len(parts) > 2 else "unknown",
                    "state": "open"
                })
            except:
                continue

    return findings


# -------------------------
# NIKTO
# -------------------------
def parse_nikto(output):
    return [
        {"type": "finding", "issue": line.strip()}
        for line in output.splitlines()
        if line.startswith("+") and "OSVDB" not in line
    ]


# -------------------------
# WHATWEB
# -------------------------
def parse_whatweb(output):
    results = []

    for line in output.splitlines():
        matches = re.findall(r"\[(.*?)\]", line)
        if matches:
            results.append({
                "type": "technology",
                "stack": matches[0]
            })

    return results


# -------------------------
# FFUF (basic structured version)
# -------------------------
def parse_ffuf(output):
    results = []

    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue

        try:
            results.append({
                "type": "endpoint",
                "url": parts[0],
                "status": int(parts[1]),
                "length": int(parts[3])
            })
        except:
            continue

    return results


# -------------------------
# MASTER NORMALIZER
# -------------------------
def normalize(tool, output):
    if tool == "subfinder":
        return parse_subfinder(output)

    if tool == "nmap":
        return parse_nmap(output)

    if tool == "nikto":
        return parse_nikto(output)

    if tool == "whatweb":
        return parse_whatweb(output)

    if tool == "ffuf":
        return parse_ffuf(output)

    return [{"type": "raw", "value": output}]