#!/usr/bin/env python3
"""
Generates final vector PDF & 300-DPI PNG figures for LaTeX thesis from data/results/.
"""

import csv
import json
import os
from datetime import datetime
import matplotlib.pyplot as plt
import numpy as np

OUT_DIR = "thesis/figures"
os.makedirs(OUT_DIR, exist_ok=True)

plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "DejaVu Serif", "Liberation Serif"],
    "mathtext.fontset": "stix",
    "font.size": 10,
    "axes.titlesize": 11,
    "axes.titleweight": "bold",
    "axes.labelsize": 10,
    "xtick.labelsize": 9,
    "ytick.labelsize": 9,
    "legend.fontsize": 8.5,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "axes.grid": True,
    "grid.linestyle": "--",
    "grid.alpha": 0.35,
    "savefig.bbox": "tight",
    "savefig.pad_inches": 0.08,
})

C_BLUE = "#0072B2"
C_ORANGE = "#D55E00"
C_TEAL = "#009E73"
C_PURPLE = "#CC79A7"
C_GRAY = "#7F7F7F"


def save_fig(fig, basename):
    pdf_path = os.path.join(OUT_DIR, f"{basename}.pdf")
    png_path = os.path.join(OUT_DIR, f"{basename}.png")
    fig.savefig(pdf_path, format="pdf")
    fig.savefig(png_path, format="png", dpi=300)
    plt.close(fig)
    print(f"[✓] Exported {pdf_path} (+ PNG)")


def short_label(name: str) -> str:
    return (
        name.replace("ghcr.io/christophetd/", "")
        .replace("madhuakula/", "")
        .replace("registry.k8s.io/", "")
        .replace("nginxinc/", "")
        .replace("curlimages/", "")
        .replace("k8s-namespace:", "k8s-audit:")
        .replace(":latest", "")
    )


# ==============================================================================
# FIGURE 1: Trivy Cold vs. Warm & K8s Audit Duration & Peak RAM (Mean ± SD)
# ==============================================================================
def plot_trivy_benchmarks(csv_path="data/results/trivy_performance_summary.csv"):
    with open(csv_path, "r", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    # Sort by warm/audit duration ascending so k8s-audit sits cleanly near the top
    rows.sort(key=lambda r: (float(r["cold_dur_mean_s"]) if int(r["cold_n"]) > 0 else float(r["warm_dur_mean_s"])))
    labels = [short_label(r["image"]) for r in rows]
    y = np.arange(len(labels))
    h = 0.36

    cold_dur = [float(r["cold_dur_mean_s"]) if int(r["cold_n"]) > 0 else np.nan for r in rows]
    cold_dur_sd = [float(r["cold_dur_sd_s"]) if int(r["cold_n"]) > 0 else 0.0 for r in rows]
    warm_dur = [float(r["warm_dur_mean_s"]) for r in rows]
    warm_dur_sd = [float(r["warm_dur_sd_s"]) for r in rows]

    cold_mem = [float(r["cold_mem_mean_mb"]) if int(r["cold_n"]) > 0 else np.nan for r in rows]
    cold_mem_sd = [float(r["cold_mem_sd_mb"]) if int(r["cold_n"]) > 0 else 0.0 for r in rows]
    warm_mem = [float(r["warm_mem_mean_mb"]) for r in rows]
    warm_mem_sd = [float(r["warm_mem_sd_mb"]) for r in rows]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 5.0), sharey=True)

    ax1.barh(y + h / 2, cold_dur, height=h, xerr=cold_dur_sd, capsize=3,
             color=C_ORANGE, edgecolor="black", linewidth=0.5, label="Cold Image Cache (N=5)")
    ax1.barh(y - h / 2, warm_dur, height=h, xerr=warm_dur_sd, capsize=3,
             color=C_BLUE, edgecolor="black", linewidth=0.5, label="Warm Image / K8s API Audit (N=5)")
    ax1.set_yticks(y)
    ax1.set_yticklabels(labels)
    ax1.set_xlabel("Scan Duration (seconds)")
    ax1.set_title("(a) Wall-Clock Execution Duration")
    ax1.legend(loc="lower right", frameon=True)

    ax2.barh(y + h / 2, cold_mem, height=h, xerr=cold_mem_sd, capsize=3,
             color=C_ORANGE, edgecolor="black", linewidth=0.5, label="Cold Image Cache (N=5)")
    ax2.barh(y - h / 2, warm_mem, height=h, xerr=warm_mem_sd, capsize=3,
             color=C_BLUE, edgecolor="black", linewidth=0.5, label="Warm Image / K8s API Audit (N=5)")
    ax2.set_xlabel("Cgroup Peak Memory (MB)")
    ax2.set_title("(b) Kernel Cgroup Peak RAM (memory.peak)")

    fig.tight_layout()
    save_fig(fig, "fig1_trivy_cold_vs_warm")


# ==============================================================================
# FIGURE 2: Falco modern_bpf Syscall Saturation & Fixed RSS Under stress-ng
# ==============================================================================
def plot_falco_stress(
    falco_log="data/dynamic/falco_alerts.json",
    phases_csv="data/attacks/phase_timestamps.csv",
):
    stress_start = None
    stress_dur = 46.6
    with open(phases_csv, "r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["phase"].strip() == "stress_ng_load":
                stress_start = datetime.fromisoformat(row["start_utc"].replace("Z", "+00:00")).timestamp()
                if row.get("end_utc"):
                    stress_end = datetime.fromisoformat(row["end_utc"].replace("Z", "+00:00")).timestamp()
                    stress_dur = max(1.0, stress_end - stress_start)

    snapshots = []
    with open(falco_log, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
                if obj.get("rule") == "Falco internal: metrics snapshot":
                    ts = datetime.fromisoformat(obj["time"].replace("Z", "+00:00")).timestamp()
                    fields = obj.get("output_fields", {})
                    snapshots.append({
                        "ts": ts,
                        "eps_k": float(fields.get("scap.evts_rate_sec", 0.0)) / 1000.0,
                        "drop_perc": float(fields.get("scap.n_drops_perc", 0.0)),
                        "rss_mb": float(fields.get("falco.memory_rss_mb", 0.0)),
                    })
            except Exception:
                continue

    window = [s for s in snapshots if stress_start and (stress_start - 12) <= s["ts"] <= (stress_start + stress_dur + 10)]
    if len(window) < 3:
        window = snapshots[-30:]

    t0 = window[0]["ts"]
    t_rel = [s["ts"] - t0 for s in window]
    eps_k = [s["eps_k"] for s in window]
    drops = [s["drop_perc"] for s in window]
    rss = [s["rss_mb"] for s in window]

    fig, (ax_top, ax_bot) = plt.subplots(2, 1, figsize=(8.5, 5.2), sharex=True,
                                         gridspec_kw={"height_ratios": [2.2, 1]})

    l1 = ax_top.plot(t_rel, eps_k, color=C_BLUE, marker="o", markersize=3.5, linewidth=1.6,
                     label="Syscall Ingestion Rate (kEPS)")
    ax_top.set_ylabel("Ingestion Rate (kEPS)", color=C_BLUE)
    ax_top.tick_params(axis="y", labelcolor=C_BLUE)

    ax_top_r = ax_top.twinx()
    ax_top_r.spines["top"].set_visible(False)
    ax_top_r.grid(False)
    l2 = ax_top_r.plot(t_rel, drops, color=C_ORANGE, linestyle="--", marker="s", markersize=3.5,
                       linewidth=1.6, label="eBPF Ring-Buffer Drop Rate (%)")
    ax_top_r.set_ylabel("Syscall Drops (%)", color=C_ORANGE)
    ax_top_r.tick_params(axis="y", labelcolor=C_ORANGE)
    ax_top_r.set_ylim(-5, 100)

    if stress_start and (t0 <= stress_start <= window[-1]["ts"]):
        s_rel = stress_start - t0
        ax_top.axvspan(s_rel, min(s_rel + stress_dur, t_rel[-1]), color=C_ORANGE, alpha=0.10)
        ax_bot.axvspan(s_rel, min(s_rel + stress_dur, t_rel[-1]), color=C_ORANGE, alpha=0.10)

    lines = l1 + l2
    ax_top.legend(lines, [l.get_label() for l in lines], loc="upper left", frameon=True)
    ax_top.set_title("Falco modern_bpf Telemetry Saturation & Denial-of-Visibility Threshold")

    ax_bot.plot(t_rel, rss, color=C_TEAL, linewidth=1.8, label="Userspace VmRSS (MB)")
    ax_bot.set_ylabel("VmRSS (MB)")
    ax_bot.set_xlabel("Elapsed Time (seconds)")
    ax_bot.set_ylim(100, max(rss) * 1.15 if rss else 270)
    ax_bot.legend(loc="upper right", frameon=True)

    fig.tight_layout()
    save_fig(fig, "fig2_falco_stress_timeseries")


# ==============================================================================
# FIGURE 3: Falco Cgroup v2 CPU & Memory Footprint Across Operational Phases
# ==============================================================================
def plot_falco_phases(
    csv_path="data/results/falco_phase_telemetry.csv",
    phases_csv="data/attacks/phase_timestamps.csv",
):
    with open(csv_path, "r", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    ts_durations = {}
    if os.path.exists(phases_csv):
        with open(phases_csv, "r", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                if r.get("start_utc") and r.get("end_utc"):
                    t0 = datetime.fromisoformat(r["start_utc"].replace("Z", "+00:00")).timestamp()
                    t1 = datetime.fromisoformat(r["end_utc"].replace("Z", "+00:00")).timestamp()
                    ts_durations[r["phase"].strip()] = max(0.0, t1 - t0)

    def get_duration(r):
        for k, v in r.items():
            if "dur" in k.lower() and v:
                try:
                    val = float(v)
                    if val > 0:
                        return val
                except ValueError:
                    pass
        return ts_durations.get(r["phase"].strip(), 0.0)

    def format_phase_label(r):
        phase = r["phase"].strip()
        dur = get_duration(r)
        if phase == "idle_baseline":
            return f"Idle Baseline\n({dur:.1f}s)"
        if phase == "runtime_attacks":
            return "Runtime Attacks\n(S11–S15)"
        if phase == "benign_controls":
            return "Benign Controls\n(S16–S20)"
        if phase == "stress_ng_load":
            return f"stress-ng Flood\n({dur:.1f}s)"
        return phase

    names = [format_phase_label(r) for r in rows]
    avg_cores = [float(r["cgroup_avg_cores"]) for r in rows]
    rss_mem = [float(r["falco_rss_peak_mb"]) for r in rows]
    cg_mem = [float(r["cgroup_peak_mem_mb"]) for r in rows]
    x = np.arange(len(names))
    w = 0.36

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.8, 3.9))

    bars1 = ax1.bar(x, avg_cores, width=0.52, color=[C_GRAY, C_BLUE, C_TEAL, C_ORANGE],
                    edgecolor="black", linewidth=0.6)
    ax1.set_xticks(x)
    ax1.set_xticklabels(names)
    ax1.set_ylabel("Mean CPU Utilization (vCPU Cores)")
    ax1.set_ylim(0, max(avg_cores) * 1.22)
    ax1.set_title("(a) Cgroup CPU Consumption by Phase")
    for b in bars1:
        ax1.annotate(f"{b.get_height():.4f}",
                     (b.get_x() + b.get_width() / 2, b.get_height()),
                     ha="center", va="bottom", fontsize=8, xytext=(0, 2),
                     textcoords="offset points")

    b_rss = ax2.bar(x - w / 2, rss_mem, width=w, color=C_BLUE, edgecolor="black", linewidth=0.6,
                    label="Process VmRSS (MB)")
    b_cg = ax2.bar(x + w / 2, cg_mem, width=w, color=C_TEAL, edgecolor="black", linewidth=0.6,
                   label="Cgroup Charged Peak (MB)")
    ax2.set_xticks(x)
    ax2.set_xticklabels(names)
    ax2.set_ylabel("Memory Footprint (MB)")
    ax2.set_ylim(0, max(max(rss_mem), max(cg_mem)) * 1.25)
    ax2.set_title("(b) Resident vs. Cgroup-Charged Memory")
    ax2.legend(loc="upper right", frameon=True)
    for bars in (b_rss, b_cg):
        for b in bars:
            ax2.annotate(f"{b.get_height():.1f}",
                         (b.get_x() + b.get_width() / 2, b.get_height()),
                         ha="center", va="bottom", fontsize=7.5, xytext=(0, 2),
                         textcoords="offset points")

    fig.tight_layout()
    save_fig(fig, "fig3_falco_phase_resources")


# ==============================================================================
# FIGURE 4: Full 20-Scenario Lifecycle Detection Efficacy (Strict vs. Coarse)
# ==============================================================================
def plot_detection_efficacy(csv_path="data/results/confusion_matrices.csv"):
    with open(csv_path, "r", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    # Select the 4 full-lifecycle comparison rows
    full_rows = [r for r in rows if "Full 20-Scenario" in r["scope"]]
    labels = [
        "Trivy Strict\n(Alone)",
        "Trivy Coarse\n(Alone)",
        "Falco Strict\n(Alone)",
        "Hybrid Strict\n(Trivy + Falco)",
        "Hybrid Coarse\n(Workload Gate)",
    ]

    precision = [float(r["Precision"]) for r in full_rows]
    recall = [float(r["Recall"]) for r in full_rows]
    specificity = [float(r["Specificity"]) for r in full_rows]
    f1_pct = [float(r["F1_Score"]) * 100.0 for r in full_rows]

    x = np.arange(len(labels))
    w = 0.19

    fig, ax = plt.subplots(figsize=(9.2, 4.3))
    b1 = ax.bar(x - 1.5 * w, precision, width=w, color=C_BLUE, edgecolor="black", linewidth=0.5, label="Precision (%)")
    b2 = ax.bar(x - 0.5 * w, recall, width=w, color=C_ORANGE, edgecolor="black", linewidth=0.5, label="Recall / TPR (%)")
    b3 = ax.bar(x + 0.5 * w, specificity, width=w, color=C_TEAL, edgecolor="black", linewidth=0.5, label="Specificity / TNR (%)")
    b4 = ax.bar(x + 1.5 * w, f1_pct, width=w, color=C_PURPLE, edgecolor="black", linewidth=0.5, label="$F_1$-Score ($\\times 100$)")

    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylabel("Score (%)")
    ax.set_ylim(0, 118)
    ax.set_title("Full 20-Scenario Lifecycle Efficacy: Strict Root-Cause vs. Coarse Gatekeeper")
    ax.legend(ncol=4, loc="upper center", frameon=True)

    for bars in (b1, b2, b3, b4):
        for b in bars:
            ax.annotate(f"{b.get_height():.1f}",
                        (b.get_x() + b.get_width() / 2, b.get_height()),
                        ha="center", va="bottom", fontsize=7.5, xytext=(0, 2),
                        textcoords="offset points")

    fig.tight_layout()
    save_fig(fig, "fig4_detection_efficacy_comparison")


if __name__ == "__main__":
    plot_trivy_benchmarks()
    plot_falco_stress()
    plot_falco_phases()
    plot_detection_efficacy()
    print(f"\n[✓] All thesis figures generated in {OUT_DIR}/")