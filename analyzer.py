INTERESTING_SUBDOMAINS = [
    "admin", "api", "dev", "staging", "test", "beta", "internal",
    "dashboard", "portal", "manage", "console", "panel", "backend",
    "vpn", "mail", "ftp", "ssh", "database", "db", "jenkins",
    "gitlab", "jira", "confluence", "kibana", "grafana",
    "backup", "old", "legacy", "demo", "sandbox", "preprod"
]

HIGH_RISK_SERVICES = {
    "ssh": "Check for weak credentials and outdated version CVEs",
    "ftp": "Test anonymous login: ftp target (user: anonymous)",
    "http": "Run nikto and ffuf for misconfigurations",
    "https": "Check SSL/TLS config and run nikto",
    "mysql": "CRITICAL: Database exposed publicly, test default creds",
    "postgresql": "CRITICAL: Database exposed publicly, test default creds",
    "mongodb": "CRITICAL: Check if auth disabled: mongo --host target",
    "redis": "CRITICAL: Check if auth disabled: redis-cli -h target ping",
    "elasticsearch": "CRITICAL: Check open index: curl http://target:9200/_cat/indices",
    "docker": "CRITICAL: Unauthenticated Docker API = RCE",
    "jenkins": "Check for unauthenticated access and script console RCE",
    "smb": "Test for EternalBlue and null sessions"
}

def detect_anomalies(findings):
    if not findings:
        return []
    anomalies = []
    for f in findings:
        ftype = f.get("type", "")

        if ftype == "endpoint":
            status = f.get("status", 0)
            url = f.get("url", "")
            sensitive_paths = ["admin", "dashboard", "panel", "config", "backup",
                             "api", "internal", "debug", "test", "dev", "secret"]
            if any(p in url.lower() for p in sensitive_paths):
                f["anomaly"] = True
                f["risk"] = "critical"
                f["reason"] = f"Sensitive path: {url}"
                anomalies.append(f)
            elif status in [200, 201]:
                f["anomaly"] = True
                f["risk"] = "high"
                f["reason"] = f"Accessible endpoint: {url} (HTTP {status})"
                anomalies.append(f)
            elif status == 403:
                f["anomaly"] = True
                f["risk"] = "medium"
                f["reason"] = f"Forbidden endpoint (may be bypassable): {url}"
                anomalies.append(f)
            elif status == 500:
                f["anomaly"] = True
                f["risk"] = "high"
                f["reason"] = f"Server error (possible injection point): {url}"
                anomalies.append(f)

        elif ftype == "port":
            service = f.get("service", "").lower()
            port = f.get("port", 0)
            version = f.get("version", "")
            hint = HIGH_RISK_SERVICES.get(service, f"Open port {port} ({service}) detected")
            f["anomaly"] = True
            f["risk"] = "critical" if service in ["mysql", "postgresql", "mongodb",
                                                    "redis", "elasticsearch", "docker"] else "high"
            f["reason"] = hint
            if version:
                f["version_hint"] = f"Version: {version} — check for known CVEs"
            anomalies.append(f)

        elif ftype == "finding":
            issue = f.get("issue", "").lower()
            risk = "high"
            if any(kw in issue for kw in ["sql", "inject", "rce", "command"]):
                risk = "critical"
            elif any(kw in issue for kw in ["info", "disclose", "version", "header"]):
                risk = "low"
            f["anomaly"] = True
            f["risk"] = risk
            anomalies.append(f)

        elif ftype == "subdomain":
            value = f.get("value", "").lower()
            subdomain_part = value.split(".")[0]
            if any(interesting in subdomain_part for interesting in INTERESTING_SUBDOMAINS):
                f["anomaly"] = True
                f["risk"] = "high"
                f["reason"] = f"Interesting subdomain: {value}"
                anomalies.append(f)

        elif ftype == "technology":
            value = f.get("value", "").lower()
            outdated = ["php/5", "apache/2.2", "nginx/1.1", "wordpress 4", "drupal 7"]
            if any(kw in value for kw in outdated):
                f["anomaly"] = True
                f["risk"] = "high"
                f["reason"] = f"Outdated technology detected: {value}"
                anomalies.append(f)

    return anomalies

def score_findings(anomalies):
    score = 0
    for a in anomalies:
        risk = a.get("risk", "low")
        if risk == "critical":
            score += 10
        elif risk == "high":
            score += 7
        elif risk == "medium":
            score += 4
        elif risk == "low":
            score += 1

    if score >= 20:
        priority = "CRITICAL — Immediate manual testing required"
    elif score >= 10:
        priority = "HIGH — Strong signals worth investigating"
    elif score >= 5:
        priority = "MEDIUM — Some interesting findings"
    else:
        priority = "LOW — Limited attack surface visible"

    return {"score": score, "priority": priority}