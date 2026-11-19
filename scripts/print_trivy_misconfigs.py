#!/usr/bin/env python3
import json
import os
import re
import csv
import sys

INPUT_JSON = "data/static/k8s_live_misconfig.json"
OUTPUT_CSV = "data/metrics/trivy_misconfigs_summary.csv"
DETAILED_CSV = "data/metrics/trivy_misconfigs_detailed.csv"

if not os.path.isfile(INPUT_JSON):
    print(f"[-] Error: File not found at {INPUT_JSON}")
    print("    Run scripts/run_trivy_k8s_job.sh first to generate the audit report.")
    sys.exit(1)

with open(INPUT_JSON, "r", encoding="utf-8", errors="replace") as f:
    raw_content = f.read()

# Cleanly parse JSON, stripping trailing benchmark lines if present
try:
    decoder = json.JSONDecoder()
    data, _ = decoder.raw_decode(raw_content)
except json.JSONDecodeError:
    # Regex fallback if content was interleaved
    clean_json = re.sub(r"===TRIVY_METRICS_START===.*", "", raw_content, flags=re.DOTALL)
    clean_json = re.sub(r"\n?BENCHMARK_METRIC[^\n]*\n?", "\n", clean_json).strip()
    data = json.loads(clean_json)

summary_rows = []
detailed_rows = []

print(f"{'Target Resource (Kind/Name)':<45} | {'CRIT':<5} | {'HIGH':<5} | {'MED':<5} | {'LOW':<5} | {'TOTAL':<5}")
print("-" * 80)

# Trivy k8s JSON schema nests findings under 'Resources'
resources = data.get("Resources") or []

# Fallback: check if the schema is wrapped under Results (e.g. trivy config)
if not resources and "Results" in data:
    resources = [{"Kind": "Manifest", "Name": os.path.basename(INPUT_JSON), "Results": data["Results"]}]

for res in resources:
    kind = res.get("Kind", "Unknown")
    name = res.get("Name", "Unknown")
    resource_id = f"{kind}/{name}"
    
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    total_misconfigs = 0

    # Misconfigurations can be top-level in resource or under 'Results'
    misconfig_list = res.get("Misconfigurations") or []
    for sub_result in res.get("Results") or []:
        misconfig_list.extend(sub_result.get("Misconfigurations") or [])

    for m in misconfig_list:
        # Filter for actual failures/violations (Status: FAIL)
        status = m.get("Status", "FAIL")
        if status != "FAIL":
            continue

        sev = m.get("Severity", "UNKNOWN").upper()
        counts[sev] = counts.get(sev, 0) + 1
        total_misconfigs += 1

        detailed_rows.append({
            "resource": resource_id,
            "id": m.get("ID", "N/A"),
            "title": m.get("Title", "N/A"),
            "severity": sev,
            "message": m.get("Message", "").replace("\n", " ").strip(),
            "resolution": m.get("Resolution", "").replace("\n", " ").strip()
        })

    if total_misconfigs > 0:
        print(f"{resource_id:<45} | {counts['CRITICAL']:<5} | {counts['HIGH']:<5} | {counts['MEDIUM']:<5} | {counts['LOW']:<5} | {total_misconfigs:<5}")
        summary_rows.append({
            "resource": resource_id,
            "critical": counts["CRITICAL"],
            "high": counts["HIGH"],
            "medium": counts["MEDIUM"],
            "low": counts["LOW"],
            "total_misconfigs": total_misconfigs
        })

print("-" * 80)

# Export Summary CSV (for Chapter 5 Tables)
with open(OUTPUT_CSV, "w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=["resource", "critical", "high", "medium", "low", "total_misconfigs"])
    writer.writeheader()
    writer.writerows(summary_rows)

# Export Detailed CSV (for Appendix A / Policy breakdown)
with open(DETAILED_CSV, "w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=["resource", "id", "title", "severity", "message", "resolution"])
    writer.writeheader()
    writer.writerows(detailed_rows)

print(f"[✓] Resource summary written to: {OUTPUT_CSV}")
print(f"[✓] Detailed findings written to: {DETAILED_CSV}")