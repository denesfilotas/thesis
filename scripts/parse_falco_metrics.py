#!/usr/bin/env python3
import json
import csv
import sys
from datetime import datetime

LOG_FILE = "data/dynamic/falco_raw_stream.json"
OUT_CSV = "data/metrics/falco_benchmarks.csv"

# Optional: define ISO UTC time windows for different test phases
# Leave empty [] to summarize the entire log file as one run
PHASES = [
    # ("idle_baseline", "2026-11-15T14:00:00Z", "2026-11-15T14:02:00Z"),
    # ("stress_ng_load", "2026-11-15T14:05:00Z", "2026-11-15T14:06:00Z"),
]

def parse_ts(ts_str):
    return datetime.fromisoformat(ts_str.replace("Z", "+00:00")).timestamp()

snapshots = []
with open(LOG_FILE, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
            if obj.get("rule") == "Falco internal: metrics snapshot":
                fields = obj.get("output_fields", {})
                snapshots.append({
                    "ts": parse_ts(obj["time"]),
                    "dt": float(fields.get("falco.duration_sec", 2.0)),
                    "cpu_perc": float(fields.get("falco.cpu_usage_perc", 0.0)),
                    # container_memory_used_mb mirrors cgroup working set; fallback to RSS
                    "mem_mb": float(fields.get("falco.container_memory_used_mb") or fields.get("falco.memory_rss_mb", 0.0)),
                    "rss_mb": float(fields.get("falco.memory_rss_mb", 0.0)),
                    "eps": float(fields.get("scap.evts_rate_sec", 0.0)),
                    "drops": int(fields.get("scap.n_drops", 0)),
                })
        except Exception:
            continue

if not snapshots:
    print(f"[-] No metrics snapshots found in {LOG_FILE}. Ensure metrics.enabled=true.")
    sys.exit(1)

if not PHASES:
    PHASES = [("full_capture", snapshots[0]["ts"], snapshots[-1]["ts"])]
else:
    PHASES = [(name, parse_ts(s), parse_ts(e)) for name, s, e in PHASES]

rows = []
print(f"{'Phase':<18} | {'Dur(s)':<7} | {'CPU(core-s)':<11} | {'AvgCores':<8} | {'PeakMB':<8} | {'AvgEPS':<9} | {'Drops':<6}")
print("-" * 82)

for name, t_start, t_end in PHASES:
    win = [s for s in snapshots if t_start <= s["ts"] <= t_end]
    if not win:
        continue

    total_dur = sum(s["dt"] for s in win)
    cpu_core_sec = sum((s["cpu_perc"] / 100.0) * s["dt"] for s in win)
    avg_cores = cpu_core_sec / total_dur if total_dur > 0 else 0.0
    peak_mb = max(s["mem_mb"] for s in win)
    avg_eps = sum(s["eps"] for s in win) / len(win)
    drops_delta = win[-1]["drops"] - win[0]["drops"]

    print(f"{name:<18} | {total_dur:<7.1f} | {cpu_core_sec:<11.4f} | {avg_cores:<8.4f} | {peak_mb:<8.2f} | {avg_eps:<9.1f} | {drops_delta:<6}")
    rows.append({
        "phase": name,
        "duration_sec": round(total_dur, 2),
        "cpu_core_sec": round(cpu_core_sec, 4),
        "avg_cpu_cores": round(avg_cores, 4),
        "peak_memory_mb": round(peak_mb, 2),
        "avg_events_per_sec": round(avg_eps, 1),
        "ebpf_drops": drops_delta
    })

with open(OUT_CSV, "w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=["phase", "duration_sec", "cpu_core_sec", "avg_cpu_cores", "peak_memory_mb", "avg_events_per_sec", "ebpf_drops"])
    writer.writeheader()
    writer.writerows(rows)

print("-" * 82)
print(f"[✓] Falco resource metrics saved to {OUT_CSV}")
