import json, glob, os

print(f"{'Image / Artifact':<50} | {'CRIT':<5} | {'HIGH':<5} | {'MED':<5} | {'LOW':<5} | {'SECRETS':<7}")
print("-" * 92)
decoder = json.JSONDecoder()

for json_path in sorted(glob.glob("data/static/*.json")):
    try:
        with open(json_path, "r", encoding="utf-8") as f:
            content = f.read()
            name = os.path.basename(json_path).replace(".json", "")
        data, _ = decoder.raw_decode(content)
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        secrets = 0
        for res in data.get("Results", []):
            for v in res.get("Vulnerabilities", []):
                sev = v.get("Severity", "UNKNOWN")
                if sev in counts: counts[sev] += 1
            secrets += len(res.get("Secrets", []))
        print(f"{name:<50} | {counts['CRITICAL']:<5} | {counts['HIGH']:<5} | {counts['MEDIUM']:<5} | {counts['LOW']:<5} | {secrets:<7}")
    except Exception as e:
        print(f"{name:<50} | Error reading JSON: {e}")