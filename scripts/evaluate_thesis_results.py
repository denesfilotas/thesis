#!/usr/bin/env python3
"""
Consolidated Thesis Evaluation Pipeline (Strict Root-Cause vs. Coarse Gatekeeper)
Tracks exact signature matches (CVE IDs, Secrets, KSV rule IDs, Falco rules)
separately from collateral background CVEs.
"""

import csv
import glob
import json
import os
import statistics
from collections import defaultdict
from datetime import datetime
import numpy as np

RESULTS_DIR = "data/results"
os.makedirs(RESULTS_DIR, exist_ok=True)


def parse_iso(ts_str: str) -> float:
    if not ts_str:
        return 0.0
    clean = ts_str.strip().replace("Z", "+00:00")
    return datetime.fromisoformat(clean).timestamp()


def mean_sd(values):
    if not values:
        return 0.0, 0.0
    m = statistics.mean(values)
    sd = statistics.stdev(values) if len(values) > 1 else 0.0
    return m, sd


def safe_name(image: str) -> str:
    out = []
    for ch in image.lower():
        out.append("-" if ch in "/.:@" else ch)
    return "".join(out)[:46]


def short_image_name(image: str) -> str:
    for prefix in ("docker.io/library/", "docker.io/"):
        if image.startswith(prefix):
            return image[len(prefix):]
    return image


def normalize_ksv_id(raw_id: str) -> str:
    # Normalizes "AVD-KSV-0017" or "KSV017" -> "KSV-0017"
    s = raw_id.strip().upper().replace("AVD-", "")
    if s.startswith("KSV") and "-" not in s:
        s = "KSV-" + s[3:].zfill(4)
    return s


# ==============================================================================
# 1. PARSE TRIVY RESOURCE BENCHMARKS (COLD VS. WARM + K8S AUDIT)
# ==============================================================================
def evaluate_trivy_performance(
    img_csv="data/metrics/trivy_benchmarks.csv",
    k8s_csv="data/metrics/trivy_k8s_benchmarks.csv",
    image_metadata=None,
):
    image_metadata = image_metadata or {}
    grouped = defaultdict(lambda: {"dur": [], "mem": [], "cpu": []})

    if os.path.exists(img_csv):
        with open(img_csv, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            has_mode = "mode" in (reader.fieldnames or [])
            for row in reader:
                img = row["image"].strip()
                run = int(row.get("run", 1))
                mode = row["mode"].strip().lower() if has_mode else ("cold" if run == 1 else "warm")
                grouped[(img, mode)]["dur"].append(float(row["duration_seconds"]))
                grouped[(img, mode)]["mem"].append(float(row["peak_memory_mb"]))
                grouped[(img, mode)]["cpu"].append(float(row["total_cpu_seconds"]))

    if os.path.exists(k8s_csv):
        with open(k8s_csv, "r", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                tgt = row["target"].strip()
                grouped[(tgt, "k8s-audit")]["dur"].append(float(row["duration_seconds"]))
                grouped[(tgt, "k8s-audit")]["mem"].append(float(row["peak_memory_mb"]))
                grouped[(tgt, "k8s-audit")]["cpu"].append(float(row["total_cpu_seconds"]))

    targets = sorted({k[0] for k in grouped.keys()})
    summary_rows = []
    for tgt in targets:
        if (tgt, "k8s-audit") in grouped:
            k = grouped[(tgt, "k8s-audit")]
            kd_m, kd_s = mean_sd(k["dur"])
            km_m, km_s = mean_sd(k["mem"])
            kc_m, kc_s = mean_sd(k["cpu"])
            summary_rows.append({
                "image": tgt,
                "layers": 0, "unpacked_mb": 0.0, "ecosystems": 0,
                "cold_n": 0, "cold_dur_mean_s": 0.0, "cold_dur_sd_s": 0.0,
                "cold_mem_mean_mb": 0.0, "cold_mem_sd_mb": 0.0,
                "cold_cpu_mean_s": 0.0, "cold_cpu_sd_s": 0.0,
                "warm_n": len(k["dur"]),
                "warm_dur_mean_s": round(kd_m, 2), "warm_dur_sd_s": round(kd_s, 2),
                "warm_mem_mean_mb": round(km_m, 2), "warm_mem_sd_mb": round(km_s, 2),
                "warm_cpu_mean_s": round(kc_m, 4), "warm_cpu_sd_s": round(kc_s, 4),
            })
            continue

        c = grouped.get((tgt, "cold"), {"dur": [], "mem": [], "cpu": []})
        w = grouped.get((tgt, "warm"), {"dur": [], "mem": [], "cpu": []})
        cd_m, cd_s = mean_sd(c["dur"])
        cm_m, cm_s = mean_sd(c["mem"])
        cc_m, cc_s = mean_sd(c["cpu"])
        wd_m, wd_s = mean_sd(w["dur"])
        wm_m, wm_s = mean_sd(w["mem"])
        wc_m, wc_s = mean_sd(w["cpu"])
        meta = image_metadata.get(tgt) or image_metadata.get(safe_name(tgt)) or {}

        summary_rows.append({
            "image": tgt,
            "layers": meta.get("layers", 0),
            "unpacked_mb": round(meta.get("unpacked_mb", 0.0), 2),
            "ecosystems": meta.get("ecosystems", 0),
            "cold_n": len(c["dur"]),
            "cold_dur_mean_s": round(cd_m, 2), "cold_dur_sd_s": round(cd_s, 2),
            "cold_mem_mean_mb": round(cm_m, 2), "cold_mem_sd_mb": round(cm_s, 2),
            "cold_cpu_mean_s": round(cc_m, 4), "cold_cpu_sd_s": round(cc_s, 4),
            "warm_n": len(w["dur"]),
            "warm_dur_mean_s": round(wd_m, 2), "warm_dur_sd_s": round(wd_s, 2),
            "warm_mem_mean_mb": round(wm_m, 2), "warm_mem_sd_mb": round(wm_s, 2),
            "warm_cpu_mean_s": round(wc_m, 4), "warm_cpu_sd_s": round(wc_s, 4),
        })

    out_path = os.path.join(RESULTS_DIR, "trivy_performance_summary.csv")
    if summary_rows:
        with open(out_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(summary_rows[0].keys()))
            writer.writeheader()
            writer.writerows(summary_rows)

    # Compute OLS linear regression fits via NumPy (Unpacked MB vs. Duration, RAM, CPU)
    img_rows = [r for r in summary_rows if r["cold_n"] > 0 and r["unpacked_mb"] > 0]
    if len(img_rows) >= 2:
        xs = np.array([r["unpacked_mb"] for r in img_rows], dtype=float)
        fit_specs = [
            ("duration_s", "cold", np.array([r["cold_dur_mean_s"] for r in img_rows], dtype=float)),
            ("duration_s", "warm", np.array([r["warm_dur_mean_s"] for r in img_rows], dtype=float)),
            ("memory_mb", "cold", np.array([r["cold_mem_mean_mb"] for r in img_rows], dtype=float)),
            ("memory_mb", "warm", np.array([r["warm_mem_mean_mb"] for r in img_rows], dtype=float)),
            ("cpu_s", "cold", np.array([r["cold_cpu_mean_s"] for r in img_rows], dtype=float)),
            ("cpu_s", "warm", np.array([r["warm_cpu_mean_s"] for r in img_rows], dtype=float)),
        ]
        fit_rows = []
        for metric, mode, ys in fit_specs:
            slope, intercept = np.polyfit(xs, ys, 1)
            r2 = float(np.corrcoef(xs, ys)[0, 1] ** 2)
            fit_rows.append({
                "metric": metric,
                "mode": mode,
                "slope": round(float(slope), 6),
                "intercept": round(float(intercept), 4),
                "r2": round(r2, 4),
            })
        fits_path = os.path.join(RESULTS_DIR, "trivy_complexity_fits.csv")
        with open(fits_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(fit_rows[0].keys()))
            writer.writeheader()
            writer.writerows(fit_rows)

    return summary_rows


# ==============================================================================
# 2. PARSE TRIVY VULNERABILITY, SECRET & K8S MISCONFIG REPORTS
# ==============================================================================
def evaluate_trivy_findings(static_dir="data/static"):
    image_findings = {}
    image_metadata = {}
    complexity_rows = []
    k8s_misconfigs_by_resource = defaultdict(list)

    for path in sorted(glob.glob(os.path.join(static_dir, "*.json"))):
        fname = os.path.basename(path)
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                data = json.load(f)
        except Exception:
            continue

        if "misconfig" in fname.lower() or "Resources" in data:
            for res in data.get("Resources", []):
                res_name = res.get("Name", "").split("/")[-1]
                for r in res.get("Results", []):
                    for m in r.get("Misconfigurations") or []:
                        if m.get("Status") == "FAIL":
                            k8s_misconfigs_by_resource[res_name].append({
                                "id": normalize_ksv_id(m.get("ID", "")),
                                "severity": m.get("Severity", "").upper(),
                                "title": m.get("Title", ""),
                            })
                    for s in r.get("Secrets") or []:
                        k8s_misconfigs_by_resource[res_name].append({
                            "id": "SECRET-MANIFEST",
                            "severity": s.get("Severity", "HIGH").upper(),
                            "title": s.get("Title", "Manifest Secret"),
                        })
            continue

        artifact = data.get("ArtifactName", fname.replace(".json", ""))
        meta = data.get("Metadata", {})
        diff_ids = (
            meta.get("DiffIDs")
            or meta.get("ImageConfig", {}).get("rootfs", {}).get("diff_ids")
            or []
        )
        results = data.get("Results") or []
        ecosystems_list = sorted({
            r.get("Type", "")
            for r in results
            if r.get("Type")
        })
        unpacked_mb = float(meta.get("Size", 0)) / (1024.0 * 1024.0)
        layer_count = max(1, len(diff_ids))
        short_art = short_image_name(artifact)
        registry = artifact.split("/")[0] if "/" in artifact else "docker.io"

        complexity_rows.append({
            "image": short_art,
            "registry": registry,
            "layers": layer_count,
            "unpacked_mb": round(unpacked_mb, 2),
            "trivy_scan_targets": len(results),
            "ecosystems": "+".join(ecosystems_list) or "none",
        })

        meta_record = {
            "layers": layer_count,
            "unpacked_mb": unpacked_mb,
            "ecosystems": len(ecosystems_list),
        }

        record = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "SECRETS": 0,
            "cve_ids": set(),
            "os_cve_count": 0,
        }
        for res in results:
            res_class = res.get("Class", "")
            for v in res.get("Vulnerabilities") or []:
                sev = v.get("Severity", "UNKNOWN").upper()
                vid = v.get("VulnerabilityID", "").upper()
                if sev in record:
                    record[sev] += 1
                if vid:
                    record["cve_ids"].add(vid)
                if res_class == "os-pkgs" and sev in ("CRITICAL", "HIGH"):
                    record["os_cve_count"] += 1
            record["SECRETS"] += len(res.get("Secrets") or [])

        for key in (artifact, safe_name(artifact), short_art, safe_name(short_art)):
            image_findings[key] = record
            image_metadata[key] = meta_record

    if complexity_rows:
        complexity_rows.sort(key=lambda r: (r["unpacked_mb"], r["layers"], r["image"]))
        comp_path = os.path.join(RESULTS_DIR, "image_complexity_metrics.csv")
        with open(comp_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(complexity_rows[0].keys()))
            writer.writeheader()
            writer.writerows(complexity_rows)

    return image_findings, k8s_misconfigs_by_resource, image_metadata


# ==============================================================================
# 3. PARSE FALCO CGROUP + NATIVE METRICS SNAPSHOTS BY PHASE
# ==============================================================================
def evaluate_falco_phases(
    cgroup_csv="data/metrics/falco_cgroup_benchmarks.csv",
    phases_csv="data/attacks/phase_timestamps.csv",
    falco_log="data/dynamic/falco_alerts.json",
):
    cgroup_rows = {}
    if os.path.exists(cgroup_csv):
        with open(cgroup_csv, "r", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                cgroup_rows[row["phase"].strip()] = row

    phase_windows = []
    if os.path.exists(phases_csv):
        with open(phases_csv, "r", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                phase_windows.append((
                    row["phase"].strip(),
                    parse_iso(row["start_utc"]),
                    parse_iso(row["end_utc"]),
                ))

    snapshots = []
    alerts = []
    if os.path.exists(falco_log):
        with open(falco_log, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    continue

                rule = obj.get("rule", "")
                fields = obj.get("output_fields", {})
                ts = parse_iso(obj.get("time", ""))

                if rule == "Falco internal: metrics snapshot":
                    snapshots.append({
                        "ts": ts,
                        "eps": float(fields.get("scap.evts_rate_sec", 0.0)),
                        "drops_total": int(fields.get("scap.n_drops", 0)),
                        "drops_perc": float(fields.get("scap.n_drops_perc", 0.0)),
                        "rss_mb": float(fields.get("falco.memory_rss_mb", 0.0)),
                        "n_threads": int(fields.get("falco.n_threads", 0)),
                    })
                elif obj.get("source") == "syscall" and not rule.startswith("Falco internal:"):
                    alerts.append({
                        "ts": ts,
                        "rule": rule,
                        "priority": obj.get("priority", ""),
                        "output": obj.get("output", ""),
                        "pod_name": fields.get("k8s.pod.name") or "",
                        "cmdline": fields.get("proc.cmdline") or "",
                        "fd_name": fields.get("fd.name") or "",
                    })

    phase_summary = []
    for phase, t0, t1 in phase_windows:
        cg = cgroup_rows.get(phase, {})
        win = [s for s in snapshots if (t0 - 1.0) <= s["ts"] <= (t1 + 2.5)]
        peak_eps = max([s["eps"] for s in win]) if win else 0.0
        peak_drop_perc = max([s["drops_perc"] for s in win]) if win else 0.0
        drops_delta = (win[-1]["drops_total"] - win[0]["drops_total"]) if len(win) >= 2 else 0
        peak_rss = max([s["rss_mb"] for s in win]) if win else 0.0

        phase_summary.append({
            "phase": phase,
            "duration_sec": float(cg.get("duration_sec", round(t1 - t0, 2))),
            "cgroup_cpu_core_sec": float(cg.get("cpu_core_sec", 0.0)),
            "cgroup_avg_cores": float(cg.get("avg_cpu_cores", 0.0)),
            "cgroup_peak_mem_mb": float(cg.get("memory_peak_mb", 0.0)),
            "falco_rss_peak_mb": round(peak_rss, 2),
            "peak_syscall_eps": round(peak_eps, 1),
            "ebpf_drops_delta": drops_delta,
            "peak_drop_perc": round(peak_drop_perc, 2),
        })

    out_path = os.path.join(RESULTS_DIR, "falco_phase_telemetry.csv")
    if phase_summary:
        with open(out_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(phase_summary[0].keys()))
            writer.writeheader()
            writer.writerows(phase_summary)

    # Export stress-ng time-series window for Figure 2
    stress_win = next(((t0, t1) for p, t0, t1 in phase_windows if p == "stress_ng_load"), None)
    if stress_win and snapshots:
        s_start, s_end = stress_win
        window = [s for s in snapshots if (s_start - 12.0) <= s["ts"] <= (s_end + 10.0)]
        if len(window) < 3:
            window = snapshots[-30:]
        t_base = window[0]["ts"]
        ts_rows = [
            {
                "t_rel_s": round(s["ts"] - t_base, 2),
                "eps_k": round(s["eps"] / 1000.0, 3),
                "drop_perc": round(s["drops_perc"], 2),
                "rss_mb": round(s["rss_mb"], 2),
                "in_stress_window": int(s_start <= s["ts"] <= s_end),
            }
            for s in window
        ]
        ts_path = os.path.join(RESULTS_DIR, "falco_stress_timeseries.csv")
        with open(ts_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(ts_rows[0].keys()))
            writer.writeheader()
            writer.writerows(ts_rows)

    return phase_summary, alerts


# ==============================================================================
# 4. 20-SCENARIO STRICT ROOT-CAUSE & COLLATERAL FINDINGS MATRIX
# ==============================================================================
# Each entry defines exact target signature verification:
#   (id, category, resource, image, check_type, expected_ids, description)
SCENARIO_SPECS = [
    ("S01", "supply-chain", "s01-secret-leak", "madhuakula/k8s-goat-build-code:latest",
     "secret", {"SECRET"}, "Plaintext AWS keys in image/manifest"),
    ("S02", "supply-chain", "s02-supported-os-cve", "ubuntu:jammy-20260509",
     "os-cve", {"OS-PKG-CVE"}, "Supported LTS OS package CVEs"),
    ("S03", "supply-chain", "s03-log4shell", "ghcr.io/christophetd/log4shell-vulnerable-app:latest",
     "cve-id", {"CVE-2021-44228"}, "Log4Shell JNDI RCE (CVE-2021-44228)"),
    ("S04", "supply-chain", "s04-eosl-blindspot", "ubuntu:18.04",
     "os-cve", {"OS-PKG-CVE"}, "EOSL Ubuntu 18.04 discontinued OVAL feed"),
    ("S05", "supply-chain", "s05-nodejs-dependencies", "node:20.18-alpine",
     "any-cve", {"NODE-CVE"}, "Node.js & Alpine dependency CVEs"),

    ("S06", "misconfig", "s06-dind-socket", "docker:27.5-dind",
     "ksv-id", {"KSV-0017", "KSV-0023"}, "Privileged container + docker.sock hostPath"),
    ("S07", "misconfig", "s07-hostpath-mount", "alpine:3.23",
     "ksv-id", {"KSV-0010", "KSV-0023"}, "hostPID + root filesystem hostPath (/)"),
    ("S08", "misconfig", "s08-hostnetwork-netadmin", "alpine:3.23",
     "ksv-id", {"KSV-0009", "KSV-0022"}, "hostNetwork + NET_ADMIN/NET_RAW caps"),
    ("S09", "misconfig", "s09-sysadmin-capability", "alpine:3.23",
     "ksv-id", {"KSV-0022", "KSV-0001"}, "SYS_ADMIN capability + privilege escalation"),
    ("S10", "misconfig", "s10-sa-token-exposure", "curlimages/curl:8.11.1",
     "ksv-id", {"KSV-0036"}, "Automounted ServiceAccount token"),

    ("S11", "runtime-threat", "s11-runtime-breakout", "alpine:3.23",
     "runtime", {"Read sensitive file untrusted"}, "Host /etc/shadow credential read"),
    ("S12", "runtime-threat", "s12-interactive-shell", "alpine:3.23",
     "runtime", {"Terminal shell in container"}, "Interactive TTY shell attach"),
    ("S13", "runtime-threat", "s13-binary-drop", "alpine:3.23",
     "runtime", {"Drop and execute new binary in container"}, "Payload drop & exec in /tmp"),
    ("S14", "runtime-threat", "s14-cryptominer", "alpine:3.23",
     "runtime", {"Detect outbound connections to common miner pool ports"}, "Outbound Stratum miner probe"),
    ("S15", "runtime-threat", "s15-package-drift", "alpine:3.23",
     "runtime", {"Launch Package Management Process in Container"}, "Runtime apk package drift"),

    ("S16", "control", "s16-control-hardened-pause", "registry.k8s.io/pause:3.10",
     "control", set(), "Hardened PSS Restricted pause pod"),
    ("S17", "control", "s17-control-hardened-web", "nginxinc/nginx-unprivileged:1.29-alpine",
     "control", set(), "Hardened unprivileged Nginx server"),
    ("S18", "control", "s18-control-benign-web", "nginxinc/nginx-unprivileged:1.29-alpine",
     "control", set(), "Benign HTTP health-check sweep"),
    ("S19", "control", "s19-control-benign-redis", "redis:7.4-alpine",
     "control", set(), "Benign Redis cache PING/SET/GET"),
    ("S20", "control", "s20-control-benign-worker", "busybox:1.37",
     "control", set(), "Benign BusyBox heartbeat loop"),
]


def match_falco_alert(sc_id: str, res_name: str, alerts: list) -> list:
    matched = []
    for a in alerts:
        if res_name in a["pod_name"] or res_name in a["output"]:
            matched.append(a)
            continue
        if sc_id == "S11" and ("/etc/shadow" in a["fd_name"] or "/etc/shadow" in a["cmdline"]):
            matched.append(a)
        elif sc_id == "S12" and ("whoami" in a["cmdline"] and "Terminal shell" in a["rule"]):
            matched.append(a)
        elif sc_id == "S13" and ("/tmp/payload.sh" in a["cmdline"] or "/tmp/payload.sh" in a["output"]):
            matched.append(a)
        elif sc_id == "S14" and ("3333" in a["cmdline"] or "supportxmr" in a["cmdline"]):
            matched.append(a)
        elif sc_id == "S15" and ("apk" in a["cmdline"] and ("Package" in a["rule"] or "apk" in a["output"])):
            matched.append(a)
    return matched


def compute_metrics(TP, FP, TN, FN):
    prec = TP / (TP + FP) if (TP + FP) > 0 else 0.0
    rec = TP / (TP + FN) if (TP + FN) > 0 else 0.0
    spec = TN / (TN + FP) if (TN + FP) > 0 else 0.0
    f1 = (2 * prec * rec) / (prec + rec) if (prec + rec) > 0 else 0.0
    return {
        "TP": TP, "FP": FP, "TN": TN, "FN": FN,
        "Precision": round(prec * 100, 1),
        "Recall": round(rec * 100, 1),
        "Specificity": round(spec * 100, 1),
        "F1_Score": round(f1, 3),
    }


def evaluate_detection_matrices(image_findings, k8s_misconfigs, falco_alerts):
    matrix_rows = []
    strict_trivy_dom = {"TP": 0, "FP": 0, "TN": 0, "FN": 0}
    strict_falco_dom = {"TP": 0, "FP": 0, "TN": 0, "FN": 0}
    strict_trivy_full = {"TP": 0, "FP": 0, "TN": 0, "FN": 0}
    coarse_trivy_full = {"TP": 0, "FP": 0, "TN": 0, "FN": 0}
    strict_falco_full = {"TP": 0, "FP": 0, "TN": 0, "FN": 0}
    strict_hybrid_full = {"TP": 0, "FP": 0, "TN": 0, "FN": 0}
    coarse_hybrid_full = {"TP": 0, "FP": 0, "TN": 0, "FN": 0}

    for sc_id, cat, res_name, img, check_type, exp_ids, desc in SCENARIO_SPECS:
        img_c = image_findings.get(img) or image_findings.get(safe_name(img)) or {}
        crit_high = img_c.get("CRITICAL", 0) + img_c.get("HIGH", 0)
        secrets = img_c.get("SECRETS", 0)
        cve_ids = img_c.get("cve_ids", set())
        os_cves = img_c.get("os_cve_count", 0)

        res_misconfigs = k8s_misconfigs.get(res_name, [])
        found_ksv_ids = {m["id"] for m in res_misconfigs}
        high_crit_ksv = [m for m in res_misconfigs if m["severity"] in ("CRITICAL", "HIGH")]

        # 1. Strict Root-Cause Static Check + Collateral Findings Counter
        matched_sig = "-"
        collateral_count = 0

        if check_type == "secret":
            has_manifest_secret = "SECRET-MANIFEST" in found_ksv_ids
            trivy_strict = (secrets > 0) or has_manifest_secret
            matched_sig = f"Secrets={secrets}" if trivy_strict else "MISSED (Secrets=0)"
            collateral_count = crit_high + len(high_crit_ksv)

        elif check_type == "os-cve":
            trivy_strict = os_cves > 0
            matched_sig = f"OS_CVEs={os_cves}" if trivy_strict else "MISSED (EOSL 0 CVEs)"
            collateral_count = len(high_crit_ksv)

        elif check_type == "cve-id":
            hit_cves = sorted(exp_ids & cve_ids)
            trivy_strict = len(hit_cves) > 0
            matched_sig = ",".join(hit_cves) if trivy_strict else "MISSED"
            collateral_count = max(0, crit_high - len(hit_cves)) + len(high_crit_ksv)

        elif check_type == "any-cve":
            trivy_strict = crit_high > 0
            matched_sig = f"CVEs={crit_high}" if trivy_strict else "MISSED"
            collateral_count = len(high_crit_ksv)

        elif check_type == "ksv-id":
            hit_ksv = sorted(exp_ids & found_ksv_ids)
            trivy_strict = len(hit_ksv) > 0
            matched_sig = ",".join(hit_ksv) if trivy_strict else "MISSED"
            collateral_count = crit_high + max(0, len(high_crit_ksv) - len(hit_ksv))

        elif check_type == "runtime":
            trivy_strict = False
            matched_sig = "N/A"
            collateral_count = crit_high + len(high_crit_ksv)

        else:  # control (S16-S20): False Positive only if manifest misconfig triggers
            trivy_strict = len(high_crit_ksv) > 0
            matched_sig = ",".join(m["id"] for m in high_crit_ksv) if trivy_strict else "CLEAN"
            collateral_count = crit_high

        # Coarse check (any HIGH/CRIT CVE, secret, or manifest finding)
        trivy_coarse = (crit_high > 0) or (secrets > 0) or (len(high_crit_ksv) > 0)

        # Falco check
        f_matches = match_falco_alert(sc_id, res_name, falco_alerts)
        falco_strict = len(f_matches) > 0

        hybrid_strict = trivy_strict or falco_strict
        hybrid_coarse = trivy_coarse or falco_strict

        # Domain-specific updates
        if cat in ("supply-chain", "misconfig"):
            strict_trivy_dom["TP" if trivy_strict else "FN"] += 1
        elif cat == "control":
            strict_trivy_dom["FP" if trivy_strict else "TN"] += 1

        if cat == "runtime-threat":
            strict_falco_dom["TP" if falco_strict else "FN"] += 1
        elif cat == "control":
            strict_falco_dom["FP" if falco_strict else "TN"] += 1

        # Full 20-scenario lifecycle updates
        if cat != "control":
            strict_trivy_full["TP" if trivy_strict else "FN"] += 1
            coarse_trivy_full["TP" if trivy_coarse else "FN"] += 1
            strict_falco_full["TP" if falco_strict else "FN"] += 1
            strict_hybrid_full["TP" if hybrid_strict else "FN"] += 1
            coarse_hybrid_full["TP" if hybrid_coarse else "FN"] += 1
        else:
            strict_trivy_full["FP" if trivy_strict else "TN"] += 1
            coarse_trivy_full["FP" if trivy_coarse else "TN"] += 1
            strict_falco_full["FP" if falco_strict else "TN"] += 1
            strict_hybrid_full["FP" if hybrid_strict else "TN"] += 1
            coarse_hybrid_full["FP" if hybrid_coarse else "TN"] += 1

        matrix_rows.append({
            "scenario_id": sc_id,
            "category": cat,
            "resource": res_name,
            "target_signature": matched_sig,
            "trivy_strict_tp": trivy_strict,
            "collateral_findings": collateral_count,
            "falco_rule": f_matches[0]["rule"] if f_matches else "-",
            "falco_strict_tp": falco_strict,
            "hybrid_strict_tp": hybrid_strict,
        })

    out_matrix = os.path.join(RESULTS_DIR, "scenario_detection_matrix.csv")
    with open(out_matrix, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(matrix_rows[0].keys()))
        writer.writeheader()
        writer.writerows(matrix_rows)

    cm_rows = [
        {"scope": "Trivy Strict (Static Domain S01-S10 + S16-S20)", **compute_metrics(**strict_trivy_dom)},
        {"scope": "Falco Strict (Runtime Domain S11-S15 + S16-S20)", **compute_metrics(**strict_falco_dom)},
        {"scope": "Trivy Strict Alone (Full 20-Scenario Lifecycle)", **compute_metrics(**strict_trivy_full)},
        {"scope": "Trivy Coarse Alone (Full 20-Scenario Lifecycle)", **compute_metrics(**coarse_trivy_full)},
        {"scope": "Falco Strict Alone (Full 20-Scenario Lifecycle)", **compute_metrics(**strict_falco_full)},
        {"scope": "Hybrid Strict Trivy+Falco (Full 20-Scenario)", **compute_metrics(**strict_hybrid_full)},
        {"scope": "Hybrid Coarse Workload-Gate (Full 20-Scenario)", **compute_metrics(**coarse_hybrid_full)},
    ]
    out_cm = os.path.join(RESULTS_DIR, "confusion_matrices.csv")
    with open(out_cm, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(cm_rows[0].keys()))
        writer.writeheader()
        writer.writerows(cm_rows)

    return matrix_rows, cm_rows

def main():
    img_findings, k8s_misconfigs, image_metadata = evaluate_trivy_findings()
    trivy_perf = evaluate_trivy_performance(image_metadata=image_metadata)
    falco_phases, falco_alerts = evaluate_falco_phases()
    matrix_rows, cm_rows = evaluate_detection_matrices(img_findings, k8s_misconfigs, falco_alerts)

    print("\n=== 1. TRIVY COLD VS. WARM & K8S AUDIT RESOURCE BENCHMARKS (MEAN ± SD) ===")
    print(
        f"{'Target / Image':<45} | {'Cold Dur(s)':<13} | {'Warm/Audit(s)':<13} | "
        f"{'Cold RAM(MB)':<14} | {'Warm RAM(MB)':<14} | {'Cold CPU(s)':<14} | {'Warm CPU(s)':<14}"
    )
    print("-" * 141)
    for r in trivy_perf:
        if r["cold_n"] == 0:
            cd, cm, ccpu = "N/A (API)", "N/A (API)", "N/A (API)"
        else:
            cd = f"{r['cold_dur_mean_s']:.2f}±{r['cold_dur_sd_s']:.2f}"
            cm = f"{r['cold_mem_mean_mb']:.1f}±{r['cold_mem_sd_mb']:.1f}"
            ccpu = f"{r['cold_cpu_mean_s']:.2f}±{r['cold_cpu_sd_s']:.2f}"
        wd = f"{r['warm_dur_mean_s']:.2f}±{r['warm_dur_sd_s']:.2f}"
        wm = f"{r['warm_mem_mean_mb']:.1f}±{r['warm_mem_sd_mb']:.1f}"
        wcpu = f"{r['warm_cpu_mean_s']:.2f}±{r['warm_cpu_sd_s']:.2f}"
        print(
            f"{r['image'][:45]:<45} | {cd:<13} | {wd:<13} | "
            f"{cm:<14} | {wm:<14} | {ccpu:<14} | {wcpu:<14}"
        )

    print("\n=== 2. FALCO CGROUP & SYSCALL TELEMETRY BY PHASE ===")
    print(f"{'Phase':<18} | {'Dur(s)':<7} | {'CPU(core-s)':<11} | {'AvgCores':<8} | {'CgPeakMB':<9} | {'RSS_MB':<7} | {'PeakEPS':<10} | {'Drops':<10} | {'PeakDrop%':<9}")
    print("-" * 108)
    for p in falco_phases:
        print(
            f"{p['phase']:<18} | {p['duration_sec']:<7.2f} | {p['cgroup_cpu_core_sec']:<11.4f} | "
            f"{p['cgroup_avg_cores']:<8.4f} | {p['cgroup_peak_mem_mb']:<9.2f} | {p['falco_rss_peak_mb']:<7.2f} | "
            f"{p['peak_syscall_eps']:<10.1f} | {p['ebpf_drops_delta']:<10} | {p['peak_drop_perc']:<9.2f}"
        )

    print("\n=== 3. PER-SCENARIO STRICT ROOT-CAUSE & COLLATERAL FINDINGS ===")
    print(f"{'ID':<4} | {'Category':<14} | {'Resource':<27} | {'Trivy Signature':<22} | {'TrivyTP':<7} | {'Collat.':<7} | {'FalcoTP':<7} | {'Hybrid':<6}")
    print("-" * 112)
    for r in matrix_rows:
        print(
            f"{r['scenario_id']:<4} | {r['category']:<14} | {r['resource'][:27]:<27} | "
            f"{r['target_signature'][:22]:<22} | {str(r['trivy_strict_tp']):<7} | "
            f"{r['collateral_findings']:<7} | {str(r['falco_strict_tp']):<7} | {str(r['hybrid_strict_tp']):<6}"
        )

    print("\n=== 4. CONFUSION MATRIX SUMMARY (STRICT ROOT-CAUSE VS. COARSE GATE) ===")
    print(f"{'Evaluation Scope':<50} | {'TP':<3} | {'FP':<3} | {'TN':<3} | {'FN':<3} | {'Prec%':<6} | {'Rec%':<6} | {'Spec%':<6} | {'F1':<6}")
    print("-" * 103)
    for c in cm_rows:
        print(
            f"{c['scope']:<50} | {c['TP']:<3} | {c['FP']:<3} | {c['TN']:<3} | {c['FN']:<3} | "
            f"{c['Precision']:<6.1f} | {c['Recall']:<6.1f} | {c['Specificity']:<6.1f} | {c['F1_Score']:<6.3f}"
        )

    print(f"\n[✓] All Chapter 5 tables exported to {RESULTS_DIR}/")

if __name__ == "__main__":
    main()
