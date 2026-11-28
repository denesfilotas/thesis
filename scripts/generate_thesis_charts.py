#!/usr/bin/env python3
"""
Generates final vector PDF & 300-DPI PNG figures for LaTeX thesis from data/results/.
Sized specifically for A4 with 3.5 cm inner + 2.5 cm outer margins (\textwidth = 15.0 cm / 5.91 in).
"""

import csv
import json
import os
from datetime import datetime
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch
import numpy as np

OUT_DIR = "thesis/figures"
os.makedirs(OUT_DIR, exist_ok=True)

# Exact A4 printable width: 21.0 cm - 3.5 cm - 2.5 cm = 15.0 cm (5.905 in)
TEXTWIDTH_IN = 5.9

plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "DejaVu Serif", "Liberation Serif"],
    "mathtext.fontset": "stix",
    "font.size": 10.0,
    "axes.titlesize": 11.0,
    "axes.titleweight": "bold",
    "axes.titlepad": 7,
    "axes.labelsize": 10.0,
    "xtick.labelsize": 9.0,
    "ytick.labelsize": 9.0,
    "legend.fontsize": 8.5,
    "legend.framealpha": 0.95,
    "legend.edgecolor": "#CCCCCC",
    "axes.spines.top": False,
    "axes.spines.right": False,
    "axes.linewidth": 0.8,
    "axes.grid": True,
    "grid.linestyle": "--",
    "grid.alpha": 0.35,
    "savefig.bbox": "tight",
    "savefig.pad_inches": 0.05,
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


def place_centered_title(fig, ax, text, pad=0.010):
    """Places a title centered at x=0.5 of the entire figure canvas above `ax`."""
    y_top = ax.get_position().y1
    fig.text(
        0.5, y_top + pad, text,
        ha="center", va="bottom", fontsize=11.0, fontweight="bold", color="#111111"
    )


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
# FIGURE 1: Trivy Cold vs. Warm & K8s Audit Duration & Peak RAM (Stacked 2x1)
# ==============================================================================
def plot_trivy_benchmarks(csv_path="data/results/trivy_performance_summary.csv"):
    with open(csv_path, "r", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    rows.sort(
        key=lambda r: (
            float(r["cold_dur_mean_s"])
            if int(r["cold_n"]) > 0
            else float(r["warm_dur_mean_s"])
        )
    )
    labels = [short_label(r["image"]) for r in rows]
    y = np.arange(len(labels))
    h = 0.38

    cold_dur = [float(r["cold_dur_mean_s"]) if int(r["cold_n"]) > 0 else np.nan for r in rows]
    cold_dur_sd = [float(r["cold_dur_sd_s"]) if int(r["cold_n"]) > 0 else 0.0 for r in rows]
    warm_dur = [float(r["warm_dur_mean_s"]) for r in rows]
    warm_dur_sd = [float(r["warm_dur_sd_s"]) for r in rows]

    cold_mem = [float(r["cold_mem_mean_mb"]) if int(r["cold_n"]) > 0 else np.nan for r in rows]
    cold_mem_sd = [float(r["cold_mem_sd_mb"]) if int(r["cold_n"]) > 0 else 0.0 for r in rows]
    warm_mem = [float(r["warm_mem_mean_mb"]) for r in rows]
    warm_mem_sd = [float(r["warm_mem_sd_mb"]) for r in rows]

    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(TEXTWIDTH_IN, 8.3))

    ax1.barh(
        y + h / 2, cold_dur, height=h, xerr=cold_dur_sd, capsize=2.8,
        color=C_BLUE, edgecolor="black", linewidth=0.6, label="Cold Image Cache (N=5)"
    )
    ax1.barh(
        y - h / 2, warm_dur, height=h, xerr=warm_dur_sd, capsize=2.8,
        color=C_ORANGE, edgecolor="black", linewidth=0.6, label="Warm Image / K8s API Audit (N=5)"
    )
    ax1.set_yticks(y)
    ax1.set_yticklabels(labels)
    ax1.set_xlabel("Scan Duration (seconds)")
    ax1.set_title(" ")  # Reserve vertical title headroom for tight_layout

    ax2.barh(
        y + h / 2, cold_mem, height=h, xerr=cold_mem_sd, capsize=2.8,
        color=C_BLUE, edgecolor="black", linewidth=0.6, label="Cold Image Cache (N=5)"
    )
    ax2.barh(
        y - h / 2, warm_mem, height=h, xerr=warm_mem_sd, capsize=2.8,
        color=C_ORANGE, edgecolor="black", linewidth=0.6, label="Warm Image / K8s API Audit (N=5)"
    )
    ax2.set_yticks(y)
    ax2.set_yticklabels(labels)
    ax2.set_xlabel("Cgroup Peak Memory (MB)")
    ax2.set_title(" ")

    handles, leg_labels = ax1.get_legend_handles_labels()
    fig.legend(
        handles, leg_labels, loc="lower center", ncol=2, frameon=True,
        bbox_to_anchor=(0.5, 0.0)
    )
    fig.tight_layout(h_pad=1.6)
    fig.subplots_adjust(bottom=0.10)

    # Center titles over full A4 figure width rather than shifted axes box
    place_centered_title(fig, ax1, "(a) Wall-Clock Execution Duration")
    place_centered_title(fig, ax2, "(b) Kernel Cgroup Peak RAM (memory.peak)")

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

    window = [
        s for s in snapshots
        if stress_start and (stress_start - 12) <= s["ts"] <= (stress_start + stress_dur + 10)
    ]
    if len(window) < 3:
        window = snapshots[-30:]

    t0 = window[0]["ts"]
    t_rel = [s["ts"] - t0 for s in window]
    eps_k = [s["eps_k"] for s in window]
    drops = [s["drop_perc"] for s in window]
    rss = [s["rss_mb"] for s in window]

    fig, (ax_top, ax_bot) = plt.subplots(
        2, 1, figsize=(TEXTWIDTH_IN, 4.9), sharex=True, gridspec_kw={"height_ratios": [2.1, 1]}
    )

    l1 = ax_top.plot(
        t_rel, eps_k, color=C_BLUE, marker="o", markersize=4.0, linewidth=1.8,
        label="Syscall Ingestion Rate (kEPS)"
    )
    ax_top.set_ylabel("Ingestion Rate (kEPS)", color=C_BLUE)
    ax_top.tick_params(axis="y", labelcolor=C_BLUE)
    ax_top.set_title(" ")

    ax_top_r = ax_top.twinx()
    ax_top_r.spines["top"].set_visible(False)
    ax_top_r.grid(False)
    l2 = ax_top_r.plot(
        t_rel, drops, color=C_ORANGE, linestyle="--", marker="s", markersize=4.0,
        linewidth=1.8, label="eBPF Ring-Buffer Drop Rate (%)"
    )
    ax_top_r.set_ylabel("Syscall Drops (%)", color=C_ORANGE)
    ax_top_r.tick_params(axis="y", labelcolor=C_ORANGE)
    ax_top_r.set_ylim(-5, 105)

    if stress_start and (t0 <= stress_start <= window[-1]["ts"]):
        s_rel = stress_start - t0
        ax_top.axvspan(s_rel, min(s_rel + stress_dur, t_rel[-1]), color=C_ORANGE, alpha=0.10)
        ax_bot.axvspan(s_rel, min(s_rel + stress_dur, t_rel[-1]), color=C_ORANGE, alpha=0.10)

    l3 = ax_bot.plot(t_rel, rss, color=C_TEAL, linewidth=1.9, label="Userspace VmRSS (MB)")
    ax_bot.set_ylabel("VmRSS (MB)")
    ax_bot.set_xlabel("Elapsed Time (seconds)")
    ax_bot.set_ylim(100, max(rss) * 1.18 if rss else 270)

    lines = l1 + l2 + l3
    fig.legend(
        lines, [l.get_label() for l in lines], loc="lower center", ncol=2, frameon=True,
        bbox_to_anchor=(0.5, 0.0)
    )
    fig.tight_layout(h_pad=0.9)
    fig.subplots_adjust(bottom=0.20)
    place_centered_title(fig, ax_top, "Falco modern_bpf Telemetry Saturation & Drop Threshold")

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
            return f"Idle\n({dur:.0f}s)"
        if phase == "runtime_attacks":
            return "Attacks\n(S11–15)"
        if phase == "benign_controls":
            return "Benign\n(S16–20)"
        if phase == "stress_ng_load":
            return f"Flood\n({dur:.0f}s)"
        return phase

    names = [format_phase_label(r) for r in rows]
    avg_cores = [float(r["cgroup_avg_cores"]) for r in rows]
    rss_mem = [float(r["falco_rss_peak_mb"]) for r in rows]
    cg_mem = [float(r["cgroup_peak_mem_mb"]) for r in rows]
    x = np.arange(len(names))
    w = 0.37

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(TEXTWIDTH_IN, 3.7))

    bars1 = ax1.bar(
        x, avg_cores, width=0.54, color=[C_GRAY, C_BLUE, C_TEAL, C_ORANGE],
        edgecolor="black", linewidth=0.6
    )
    ax1.set_xticks(x)
    ax1.set_xticklabels(names, fontsize=8.5)
    ax1.set_ylabel("Mean CPU (vCPU Cores)")
    ax1.set_ylim(0, max(avg_cores) * 1.25)
    ax1.set_title("(a) Cgroup CPU by Phase", loc="center")
    for b in bars1:
        ax1.annotate(
            f"{b.get_height():.3f}",
            (b.get_x() + b.get_width() / 2, b.get_height()),
            ha="center", va="bottom", fontsize=8.0, xytext=(0, 2),
            textcoords="offset points"
        )

    b_rss = ax2.bar(
        x - w / 2, rss_mem, width=w, color=C_BLUE, edgecolor="black", linewidth=0.6,
        label="Process VmRSS (MB)"
    )
    b_cg = ax2.bar(
        x + w / 2, cg_mem, width=w, color=C_TEAL, edgecolor="black", linewidth=0.6,
        label="Cgroup Charged Peak (MB)"
    )
    ax2.set_xticks(x)
    ax2.set_xticklabels(names, fontsize=8.5)
    ax2.set_ylabel("Memory Footprint (MB)")
    ax2.set_ylim(0, max(max(rss_mem), max(cg_mem)) * 1.25)
    ax2.set_title("(b) Resident vs. Cgroup RAM", loc="center")
    for bars in (b_rss, b_cg):
        for b in bars:
            ax2.annotate(
                f"{b.get_height():.0f}",
                (b.get_x() + b.get_width() / 2, b.get_height()),
                ha="center", va="bottom", fontsize=7.8, xytext=(0, 2),
                textcoords="offset points"
            )

    handles, leg_labels = ax2.get_legend_handles_labels()
    fig.legend(
        handles, leg_labels, loc="lower center", ncol=2, frameon=True,
        bbox_to_anchor=(0.5, 0.0)
    )
    fig.tight_layout(w_pad=1.0)
    fig.subplots_adjust(bottom=0.22)
    save_fig(fig, "fig3_falco_phase_resources")


# ==============================================================================
# FIGURE 4: Full 20-Scenario Lifecycle Detection Efficacy (Strict vs. Coarse)
# ==============================================================================
def plot_detection_efficacy(csv_path="data/results/confusion_matrices.csv"):
    with open(csv_path, "r", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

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
    w = 0.20

    fig, ax = plt.subplots(figsize=(TEXTWIDTH_IN, 4.2))
    b1 = ax.bar(x - 1.5 * w, precision, width=w, color=C_BLUE, edgecolor="black", linewidth=0.6, label="Precision (%)")
    b2 = ax.bar(x - 0.5 * w, recall, width=w, color=C_ORANGE, edgecolor="black", linewidth=0.6, label="Recall / TPR (%)")
    b3 = ax.bar(x + 0.5 * w, specificity, width=w, color=C_TEAL, edgecolor="black", linewidth=0.6, label="Specificity (%)")
    b4 = ax.bar(x + 1.5 * w, f1_pct, width=w, color=C_PURPLE, edgecolor="black", linewidth=0.6, label="$F_1$-Score ($\\times 100$)")

    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=8.5)
    ax.set_ylabel("Score (%)")
    ax.set_ylim(0, 120)
    ax.set_title(" ")

    for bars in (b1, b2, b3, b4):
        for b in bars:
            ax.annotate(
                f"{b.get_height():.1f}",
                (b.get_x() + b.get_width() / 2, b.get_height()),
                ha="center", va="bottom", fontsize=7.5, rotation=90, xytext=(0, 3),
                textcoords="offset points"
            )

    handles, leg_labels = ax.get_legend_handles_labels()
    fig.legend(
        handles, leg_labels, loc="lower center", ncol=2, frameon=True,
        bbox_to_anchor=(0.5, 0.0)
    )
    fig.tight_layout()
    fig.subplots_adjust(bottom=0.25)
    place_centered_title(fig, ax, "Full 20-Scenario Lifecycle Efficacy: Strict vs. Coarse Gatekeeper")
    save_fig(fig, "fig4_detection_efficacy_comparison")


# ==============================================================================
# FIGURE 5: Image Complexity vs. Scan Duration & Cgroup Peak RAM (Stacked 2x1)
# ==============================================================================
def plot_complexity_scaling(csv_path="data/results/trivy_performance_summary.csv"):
    complexity = {
        "registry.k8s.io/pause:3.10": (1, 0.30, 0),
        "busybox:1.37": (1, 2.11, 0),
        "alpine:3.23": (1, 3.67, 1),
        "curlimages/curl:8.11.1": (3, 9.11, 1),
        "redis:7.4-alpine": (7, 15.65, 1),
        "nginxinc/nginx-unprivileged:1.29-alpine": (9, 22.01, 1),
        "ubuntu:18.04": (1, 24.50, 1),
        "ubuntu:jammy-20260509": (1, 28.36, 1),
        "node:20.18-alpine": (4, 45.32, 2),
        "madhuakula/k8s-goat-build-code:latest": (5, 84.75, 3),
        "ghcr.io/christophetd/log4shell-vulnerable-app:latest": (5, 85.41, 2),
        "docker:27.5-dind": (16, 130.57, 1),
    }

    with open(csv_path, "r", encoding="utf-8") as f:
        rows = [r for r in csv.DictReader(f) if int(r["cold_n"]) > 0 and r["image"] in complexity]

    labels = [short_label(r["image"]) for r in rows]
    layers = np.array([complexity[r["image"]][0] for r in rows])
    comp_mb = np.array([complexity[r["image"]][1] for r in rows])
    targets = np.array([complexity[r["image"]][2] for r in rows])

    cold_dur = np.array([float(r["cold_dur_mean_s"]) for r in rows])
    cold_dur_sd = np.array([float(r["cold_dur_sd_s"]) for r in rows])
    warm_dur = np.array([float(r["warm_dur_mean_s"]) for r in rows])
    warm_dur_sd = np.array([float(r["warm_dur_sd_s"]) for r in rows])

    cold_mem = np.array([float(r["cold_mem_mean_mb"]) for r in rows])
    cold_mem_sd = np.array([float(r["cold_mem_sd_mb"]) for r in rows])
    warm_mem = np.array([float(r["warm_mem_mean_mb"]) for r in rows])
    warm_mem_sd = np.array([float(r["warm_mem_sd_mb"]) for r in rows])

    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(TEXTWIDTH_IN, 8.2), sharex=True)
    x_grid = np.linspace(0, 138, 200)
    os_mask = targets <= 1
    multi_mask = targets >= 2
    sizes = 38 + layers * 8.0

    def render_panel(ax, y_c, sd_c, y_w, sd_w, ylabel, ylim, callouts):
        mc, bc = np.polyfit(comp_mb, y_c, 1)
        r2_c = np.corrcoef(comp_mb, y_c)[0, 1] ** 2
        mw, bw = np.polyfit(comp_mb, y_w, 1)
        r2_w = np.corrcoef(comp_mb, y_w)[0, 1] ** 2

        ax.plot(
            x_grid, mc * x_grid + bc, "--", color=C_BLUE, alpha=0.7, lw=1.5,
            label=f"Cold Linear Fit ($R^2={r2_c:.2f}$)"
        )
        ax.plot(
            x_grid, mw * x_grid + bw, ":", color=C_ORANGE, alpha=0.8, lw=1.5,
            label=f"Warm Linear Fit ($R^2={r2_w:.2f}$)"
        )

        ax.errorbar(comp_mb, y_c, yerr=sd_c, fmt="none", ecolor=C_BLUE, elinewidth=1.1, capsize=2.8, alpha=0.85)
        ax.errorbar(comp_mb, y_w, yerr=sd_w, fmt="none", ecolor=C_ORANGE, elinewidth=1.1, capsize=2.8, alpha=0.85)

        ax.scatter(
            comp_mb[os_mask], y_c[os_mask], s=sizes[os_mask], c=C_BLUE, marker="o",
            edgecolors="black", linewidths=0.7, zorder=4, label="Cold Cache (OS / Minimal)"
        )
        ax.scatter(
            comp_mb[multi_mask], y_c[multi_mask], s=sizes[multi_mask], c=C_BLUE, marker="D",
            edgecolors="black", linewidths=0.8, zorder=5, label="Cold Cache (Multi-Ecosystem)"
        )
        ax.scatter(
            comp_mb[os_mask], y_w[os_mask], s=sizes[os_mask], c=C_ORANGE, marker="o",
            edgecolors="black", linewidths=0.7, zorder=4, label="Warm Cache (OS / Minimal)"
        )
        ax.scatter(
            comp_mb[multi_mask], y_w[multi_mask], s=sizes[multi_mask], c=C_ORANGE, marker="D",
            edgecolors="black", linewidths=0.8, zorder=5, label="Warm Cache (Multi-Ecosystem)"
        )

        for img_name, dx, dy, ha in callouts:
            idx = next(i for i, r in enumerate(rows) if r["image"] == img_name)
            ax.annotate(
                f"{labels[idx]} ({layers[idx]}L)",
                xy=(comp_mb[idx], y_c[idx]),
                xytext=(comp_mb[idx] + dx, y_c[idx] + dy),
                ha=ha, fontsize=8.5,
                arrowprops=dict(arrowstyle="-", color="#555555", lw=0.75, shrinkA=0, shrinkB=3),
            )

        ax.set_ylabel(ylabel)
        ax.set_title(" ")
        ax.set_xlim(-5, 142)
        ax.set_ylim(*ylim)

    render_panel(
        ax1, cold_dur, cold_dur_sd, warm_dur, warm_dur_sd,
        ylabel="Mean Scan Duration (seconds)",
        ylim=(0.2, 4.25),
        callouts=[
            ("redis:7.4-alpine", 4.5, 0.35, "left"),
            ("node:20.18-alpine", 4.5, 0.25, "left"),
            ("madhuakula/k8s-goat-build-code:latest", -5.0, -0.45, "right"),
            ("ghcr.io/christophetd/log4shell-vulnerable-app:latest", -4.5, 0.35, "right"),
            ("docker:27.5-dind", -5.5, -0.35, "right"),
        ],
    )

    render_panel(
        ax2, cold_mem, cold_mem_sd, warm_mem, warm_mem_sd,
        ylabel="Cgroup Peak Memory (MB)",
        ylim=(60, 890),
        callouts=[
            ("redis:7.4-alpine", 4.5, 65.0, "left"),
            ("node:20.18-alpine", -4.5, 80.0, "right"),
            ("madhuakula/k8s-goat-build-code:latest", 3.5, -95.0, "left"),
            ("ghcr.io/christophetd/log4shell-vulnerable-app:latest", -4.5, 75.0, "right"),
            ("docker:27.5-dind", -5.5, -55.0, "right"),
        ],
    )

    ax2.set_xlabel("Compressed Image Size (MB)")

    handles, leg_labels = ax1.get_legend_handles_labels()
    fig.legend(
        handles, leg_labels, loc="lower center", ncol=2, frameon=True,
        bbox_to_anchor=(0.5, 0.0)
    )
    fig.tight_layout(h_pad=1.4)
    fig.subplots_adjust(bottom=0.16)

    place_centered_title(fig, ax1, "(a) Compressed Image Size vs. Scan Duration")
    place_centered_title(fig, ax2, "(b) Compressed Image Size vs. Cgroup Peak RAM")

    save_fig(fig, "fig5_complexity_scaling")


# ==============================================================================
# FIGURE 6: Proposed Integrated Defense-in-Depth Container Security Framework
# ==============================================================================
def plot_integrated_framework():
    fig, ax = plt.subplots(figsize=(TEXTWIDTH_IN, 5.6))
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 64)
    ax.axis("off")

    ax.text(
        50, 61.6,
        "Proposed Integrated Defense-in-Depth Container Security Framework",
        ha="center", va="center", fontsize=10.5, fontweight="bold", color="#111111",
    )

    def draw_box(x, y, w, h, facecolor, edgecolor, lw=1.0, rounding=0.8, zorder=2):
        box = FancyBboxPatch(
            (x, y), w, h,
            boxstyle=f"round,pad=0,rounding_size={rounding}",
            facecolor=facecolor, edgecolor=edgecolor, linewidth=lw, zorder=zorder,
        )
        ax.add_patch(box)

    def draw_card(x, y, w, h, title, bullets, accent_color):
        draw_box(x, y, w, h, facecolor="#FFFFFF", edgecolor=accent_color, lw=0.95, rounding=0.6, zorder=3)
        ax.text(
            x + 0.85, y + h - 1.75, title,
            ha="left", va="center", fontsize=8.5, fontweight="bold", color=accent_color, zorder=4,
        )
        body = "\n".join(f"• {b}" for b in bullets)
        ax.text(
            x + 0.85, y + h - 3.35, body,
            ha="left", va="top", fontsize=7.8, color="#222222", linespacing=1.28, zorder=4,
        )

    stages = [
        {
            "x": 1.2,
            "color": C_BLUE,
            "tint": "#F2F7FB",
            "header": "1. Image Creation,\nTesting & Accreditation",
            "cards": [
                (
                    41.65, 9.8,
                    "Image Minimization",
                    [
                        "Minimal bases & debloaters",
                        "Cut scan time, RAM & CVEs",
                    ],
                ),
                (
                    30.90, 9.8,
                    "Static Gate (Trivy)",
                    [
                        "Fail builds on EOSL images",
                        "Automate scan triage",
                    ],
                ),
                (
                    20.15, 9.8,
                    "App-Level SAST",
                    [
                        "Pair image scans with SAST",
                        "Catch custom code flaws",
                        "Scan source for secrets",
                    ],
                ),
            ],
        },
        {
            "x": 34.6,
            "color": C_PURPLE,
            "tint": "#FAF3F7",
            "header": "2. Image Storage\nand Retrieval",
            "cards": [
                (
                    36.30, 15.1,
                    "Immutable Digests",
                    [
                        "Pin images to SHA256 hashes",
                        "Prevent silent tag drift",
                        "Block supply-chain tampering",
                    ],
                ),
                (
                    20.20, 15.1,
                    "CI/CD & Cache Hygiene",
                    [
                        "Pin CI tasks to commit SHAs",
                        "Mount persistent Trivy cache",
                        "Schedule DB syncs for cache",
                    ],
                ),
            ],
        },
        {
            "x": 68.0,
            "color": C_TEAL,
            "tint": "#F1F9F6",
            "header": "3. Deployment &\nManagement",
            "cards": [
                (
                    41.65, 9.8,
                    "Admission (PSS)",
                    [
                        "Enforce Pod Security (PSS)",
                        "Block privilege escalations",
                        "Drop Linux capabilities",
                    ],
                ),
                (
                    30.90, 9.8,
                    "Continuous Auditing",
                    [
                        "Re-scan running workloads",
                        "Audit cluster config drift",
                    ],
                ),
                (
                    20.15, 9.8,
                    "Runtime (Falco)",
                    [
                        "Tune modern_bpf ring buffers",
                        "Keep default rules updated",
                        "Add custom & app rules",
                    ],
                ),
            ],
        },
    ]

    col_w = 30.8
    for idx, st in enumerate(stages):
        x0 = st["x"]
        draw_box(x0, 19.2, col_w, 39.8, facecolor=st["tint"], edgecolor=st["color"], lw=1.15, rounding=0.9, zorder=1)
        draw_box(x0, 52.4, col_w, 6.6, facecolor=st["color"], edgecolor=st["color"], lw=1.0, rounding=0.8, zorder=2)
        ax.text(
            x0 + col_w / 2, 55.7, st["header"],
            ha="center", va="center", fontsize=9.0, fontweight="bold", color="white", zorder=3,
        )

        for cy, ch, ctitle, cbullets in st["cards"]:
            draw_card(x0 + 0.85, cy, col_w - 1.7, ch, ctitle, cbullets, st["color"])

        if idx < len(stages) - 1:
            arrow = FancyArrowPatch(
                (x0 + col_w + 0.15, 36.0), (x0 + col_w + 2.45, 36.0),
                arrowstyle="-|>,head_length=5.0,head_width=3.2",
                linewidth=1.5, color="#333333", zorder=5,
            )
            ax.add_patch(arrow)

    found_color = "#3B4252"
    draw_box(1.2, 1.5, 97.6, 14.3, facecolor="#F4F5F7", edgecolor=found_color, lw=1.15, rounding=0.9, zorder=1)
    draw_box(1.2, 11.4, 97.6, 4.4, facecolor=found_color, edgecolor=found_color, lw=1.0, rounding=0.8, zorder=2)
    ax.text(
        50.0, 13.6,
        "Cross-Cutting Foundation: Trust Boundaries & Least Privilege (Section 6.4)",
        ha="center", va="center", fontsize=8.8, fontweight="bold", color="white", zorder=3,
    )

    foundation_cards = [
        (
            2.1, 47.2,
            "Least-Privilege & Trust Boundaries",
            [
                "Restrict audit & daemon RBAC permissions",
                "Isolate tools across trust boundaries",
            ],
        ),
        (
            50.7, 47.2,
            "Pipeline Parity & Cross-Monitoring",
            [
                "Vet security tools via standard CI/CD gates",
                "Scan Falco via Trivy; watch Trivy via Falco",
            ],
        ),
    ]
    for fx, fw, ftitle, fbullets in foundation_cards:
        draw_card(fx, 2.4, fw, 8.1, ftitle, fbullets, found_color)

    for st in stages:
        cx = st["x"] + col_w / 2
        v_arrow = FancyArrowPatch(
            (cx, 15.9), (cx, 19.1),
            arrowstyle="<->,head_length=4.2,head_width=2.6",
            linewidth=1.2, color=found_color, zorder=5,
        )
        ax.add_patch(v_arrow)

    fig.tight_layout()
    save_fig(fig, "fig6_integrated_security_framework")


if __name__ == "__main__":
    plot_trivy_benchmarks()
    plot_falco_stress()
    plot_falco_phases()
    plot_detection_efficacy()
    plot_complexity_scaling()
    plot_integrated_framework()
    print(f"\n[✓] All thesis figures generated in {OUT_DIR}/")