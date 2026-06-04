def detect_anomalies(findings):
    if not findings:
        return []

    anomalies = []

    for f in findings:
        if f.get("type") == "endpoint":
            if f.get("status") in [200, 500] or f.get("length", 0) > 1000:
                f["anomaly"] = True
                anomalies.append(f)

        elif f.get("type") == "port":
            if f.get("service") in ["http", "ssh", "ftp"]:
                f["anomaly"] = True
                anomalies.append(f)

        elif f.get("type") == "finding":
            f["anomaly"] = True
            anomalies.append(f)

    return anomalies