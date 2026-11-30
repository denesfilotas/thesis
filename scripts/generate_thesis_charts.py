#!/usr/bin/env python3
"""
Generates final vector PDF & 300-DPI PNG figures for LaTeX thesis from data/results/.
"""

import csv
import os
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


def place_centered_title(fig, ax, text, pad=0.012):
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
# FIGURE 1: Trivy Cold vs. Warm & K8s Audit Duration & Peak RAM (1x2 Bars)
#           + Supplementary Standalone CPU Chart (fig1c_trivy_cpu)
# ==============================================================================
def _render_single_trivy_barh(rows, cold_col, cold_sd_col, warm_col, warm_sd_col, xlabel, title, basename):
    labels = [short_label(r["image"]) for r in rows]
    y = np.arange(len(labels))
    h = 0.38

    cold_val = [float(r[cold_col]) if int(r["cold_n"]) > 0 else np.nan for r in rows]
    cold_err = [float(r[cold_sd_col]) if int(r["cold_n"]) > 0 else 0.0 for r in rows]
    warm_val = [float(r[warm_col]) for r in rows]
    warm_err = [float(r[warm_sd_col]) for r in rows]

    fig, ax = plt.subplots(figsize=(TEXTWIDTH_IN, 4.4))
    ax.barh(
        y + h / 2, cold_val, height=h, xerr=cold_err, capsize=2.8,
        color=C_BLUE, edgecolor="black", linewidth=0.6, label="Cold Image Cache (N=5)"
    )
    ax.barh(
        y - h / 2, warm_val, height=h, xerr=warm_err, capsize=2.8,
        color=C_ORANGE, edgecolor="black", linewidth=0.6, label="Warm Image / K8s API Audit (N=5)"
    )
    ax.set_yticks(y)
    ax.set_yticklabels(labels)
    ax.set_xlabel(xlabel)
    ax.set_title(" ")

    handles, leg_labels = ax.get_legend_handles_labels()
    fig.legend(
        handles, leg_labels, loc="lower center", ncol=2, frameon=True,
        bbox_to_anchor=(0.5, 0.0)
    )
    fig.tight_layout()
    fig.subplots_adjust(bottom=0.20)
    place_centered_title(fig, ax, title)
    save_fig(fig, basename)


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

    # Primary thesis Figure 1: 1x2 side-by-side (Duration & Peak RAM)
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(TEXTWIDTH_IN, 4.6), sharey=True)

    ax1.barh(
        y + h / 2, cold_dur, height=h, xerr=cold_dur_sd, capsize=2.4,
        color=C_BLUE, edgecolor="black", linewidth=0.55, label="Cold Image Cache (N=5)"
    )
    ax1.barh(
        y - h / 2, warm_dur, height=h, xerr=warm_dur_sd, capsize=2.4,
        color=C_ORANGE, edgecolor="black", linewidth=0.55, label="Warm Image / K8s API Audit (N=5)"
    )
    ax1.set_yticks(y)
    ax1.set_yticklabels(labels, fontsize=8.8)
    ax1.set_xlabel("Scan Duration (seconds)", fontsize=9.5)
    ax1.set_title("(a) Wall-Clock Duration", fontsize=10.0)
    ax1.set_xlim(left=0)

    ax2.barh(
        y + h / 2, cold_mem, height=h, xerr=cold_mem_sd, capsize=2.4,
        color=C_BLUE, edgecolor="black", linewidth=0.55, label="Cold Image Cache (N=5)"
    )
    ax2.barh(
        y - h / 2, warm_mem, height=h, xerr=warm_mem_sd, capsize=2.4,
        color=C_ORANGE, edgecolor="black", linewidth=0.55, label="Warm Image / K8s API Audit (N=5)"
    )
    ax2.set_xlabel("Cgroup Peak Memory (MB)", fontsize=9.5)
    ax2.set_title("(b) Cgroup Peak RAM", fontsize=10.0)
    ax2.set_xlim(left=0)

    handles, leg_labels = ax1.get_legend_handles_labels()
    fig.legend(
        handles, leg_labels, loc="lower center", ncol=2, frameon=True,
        bbox_to_anchor=(0.5, 0.0)
    )
    fig.tight_layout(w_pad=0.8)
    fig.subplots_adjust(bottom=0.18)
    save_fig(fig, "fig1_trivy_cold_vs_warm")

    # Supplementary standalone chart for remaining metric (CPU Time)
    _render_single_trivy_barh(
        rows,
        cold_col="cold_cpu_mean_s", cold_sd_col="cold_cpu_sd_s",
        warm_col="warm_cpu_mean_s", warm_sd_col="warm_cpu_sd_s",
        xlabel="Total CPU Time (seconds)",
        title="Trivy CPU Consumption (Cold vs. Warm)",
        basename="fig1c_trivy_cpu",
    )


# ==============================================================================
# FIGURE 2: Falco modern_bpf Syscall Saturation & Fixed RSS Under stress-ng
# ==============================================================================
def plot_falco_stress(csv_path="data/results/falco_stress_timeseries.csv"):
    with open(csv_path, "r", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    t_rel = [float(r["t_rel_s"]) for r in rows]
    eps_k = [float(r["eps_k"]) for r in rows]
    drops = [float(r["drop_perc"]) for r in rows]
    rss = [float(r["rss_mb"]) for r in rows]
    stress_t = [float(r["t_rel_s"]) for r in rows if int(r["in_stress_window"]) == 1]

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

    if stress_t:
        ax_top.axvspan(min(stress_t), max(stress_t), color=C_ORANGE, alpha=0.10)
        ax_bot.axvspan(min(stress_t), max(stress_t), color=C_ORANGE, alpha=0.10)

    l3 = ax_bot.plot(t_rel, rss, color=C_TEAL, linewidth=1.9, label="Userspace VmRSS (MB)")
    ax_bot.set_ylabel("VmRSS (MB)")
    ax_bot.set_xlabel("Elapsed Time (seconds)")
    ax_bot.set_ylim(100, max(rss) * 1.18)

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
def plot_falco_phases(csv_path="data/results/falco_phase_telemetry.csv"):
    with open(csv_path, "r", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    phase_titles = {
        "idle_baseline": lambda d: f"Idle\n({d:.0f}s)",
        "runtime_attacks": lambda _: "Attacks\n(S11-15)",
        "benign_controls": lambda _: "Control\n(S16-20)",
        "stress_ng_load": lambda d: f"Flood\n({d:.0f}s)",
    }

    names = [
        phase_titles[r["phase"].strip()](float(r["duration_sec"]))
        for r in rows
    ]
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
# FIGURE 5: Image Complexity vs. Cgroup Peak RAM (Primary Thesis Figure)
#           + Supplementary Standalone Duration & CPU Charts (fig5a, fig5c)
# ==============================================================================
def _render_complexity_scatter(
    img_size_mb, layers, os_mask, multi_mask, labels,
    y_c, sd_c, y_w, sd_w, cold_fit, warm_fit, ylabel, title, basename
):
    fig, ax = plt.subplots(figsize=(TEXTWIDTH_IN, 4.5))
    xmax = float(np.max(img_size_mb))
    ymax = float(max(np.max(y_c + sd_c), np.max(y_w + sd_w)))
    x_grid = np.linspace(0, xmax * 1.05, 200)
    sizes = 38 + layers * 8.0

    mc, bc, r2_c = cold_fit
    mw, bw, r2_w = warm_fit

    ax.plot(
        x_grid, mc * x_grid + bc, "--", color=C_BLUE, alpha=0.7, lw=1.5,
        label=f"Cold Linear Fit ($R^2={r2_c:.2f}$)"
    )
    ax.plot(
        x_grid, mw * x_grid + bw, ":", color=C_ORANGE, alpha=0.8, lw=1.5,
        label=f"Warm Linear Fit ($R^2={r2_w:.2f}$)"
    )

    ax.errorbar(img_size_mb, y_c, yerr=sd_c, fmt="none", ecolor=C_BLUE, elinewidth=1.1, capsize=2.8, alpha=0.85)
    ax.errorbar(img_size_mb, y_w, yerr=sd_w, fmt="none", ecolor=C_ORANGE, elinewidth=1.1, capsize=2.8, alpha=0.85)

    ax.scatter(
        img_size_mb[os_mask], y_c[os_mask], s=sizes[os_mask], c=C_BLUE, marker="o",
        edgecolors="black", linewidths=0.7, zorder=4, label="Cold Cache (OS / Minimal)"
    )
    ax.scatter(
        img_size_mb[multi_mask], y_c[multi_mask], s=sizes[multi_mask], c=C_BLUE, marker="D",
        edgecolors="black", linewidths=0.8, zorder=5, label="Cold Cache (Multi-Ecosystem)"
    )
    ax.scatter(
        img_size_mb[os_mask], y_w[os_mask], s=sizes[os_mask], c=C_ORANGE, marker="o",
        edgecolors="black", linewidths=0.7, zorder=4, label="Warm Cache (OS / Minimal)"
    )
    ax.scatter(
        img_size_mb[multi_mask], y_w[multi_mask], s=sizes[multi_mask], c=C_ORANGE, marker="D",
        edgecolors="black", linewidths=0.8, zorder=5, label="Warm Cache (Multi-Ecosystem)"
    )

    notable_indices = sorted(
        set(np.argsort(y_c)[-4:].tolist() + np.where(multi_mask)[0].tolist()),
        key=lambda i: y_c[i],
    )
    dy_steps = [-0.08, 0.02, 0.08, -0.06]
    for rank, idx in enumerate(notable_indices):
        place_left = img_size_mb[idx] > xmax * 0.55
        dx = -xmax * 0.04 if place_left else xmax * 0.04
        dy = ymax * dy_steps[rank % len(dy_steps)]
        ha = "right" if place_left else "left"
        ax.annotate(
            f"{labels[idx]} ({layers[idx]}L)",
            xy=(img_size_mb[idx], y_c[idx]),
            xytext=(img_size_mb[idx] + dx, max(ymax * 0.04, y_c[idx] + dy)),
            ha=ha, fontsize=8.2,
            arrowprops=dict(arrowstyle="-", color="#555555", lw=0.75, shrinkA=0, shrinkB=3),
        )

    ax.set_xlabel("Unpacked Image Size (MB)")
    ax.set_ylabel(ylabel)
    ax.set_title(" ")
    ax.set_xlim(-xmax * 0.04, xmax * 1.08)
    ax.set_ylim(0, ymax * 1.18)

    handles, leg_labels = ax.get_legend_handles_labels()
    fig.legend(
        handles, leg_labels, loc="lower center", ncol=2, frameon=True,
        bbox_to_anchor=(0.5, 0.0)
    )
    fig.tight_layout()
    fig.subplots_adjust(bottom=0.28)
    place_centered_title(fig, ax, title)
    save_fig(fig, basename)


def plot_complexity_scaling(
    csv_path="data/results/trivy_performance_summary.csv",
    fits_csv="data/results/trivy_complexity_fits.csv",
):
    with open(csv_path, "r", encoding="utf-8") as f:
        rows = [
            r for r in csv.DictReader(f)
            if int(r["cold_n"]) > 0 and float(r["unpacked_mb"]) > 0
        ]

    fits = {}
    with open(fits_csv, "r", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            fits[(r["metric"], r["mode"])] = (
                float(r["slope"]),
                float(r["intercept"]),
                float(r["r2"]),
            )

    labels = [short_label(r["image"]) for r in rows]
    layers = np.array([int(r["layers"]) for r in rows])
    img_size_mb = np.array([float(r["unpacked_mb"]) for r in rows])
    ecosystems = np.array([int(r["ecosystems"]) for r in rows])
    os_mask = ecosystems <= 1
    multi_mask = ecosystems >= 2

    # Primary thesis Figure 5: Cgroup Peak RAM vs. Unpacked Image Size
    _render_complexity_scatter(
        img_size_mb, layers, os_mask, multi_mask, labels,
        y_c=np.array([float(r["cold_mem_mean_mb"]) for r in rows]),
        sd_c=np.array([float(r["cold_mem_sd_mb"]) for r in rows]),
        y_w=np.array([float(r["warm_mem_mean_mb"]) for r in rows]),
        sd_w=np.array([float(r["warm_mem_sd_mb"]) for r in rows]),
        cold_fit=fits[("memory_mb", "cold")],
        warm_fit=fits[("memory_mb", "warm")],
        ylabel="Cgroup Peak Memory (MB)",
        title="Unpacked Image Size vs. Cgroup Peak RAM",
        basename="fig5_complexity_scaling",
    )

    # Supplementary standalone charts for remaining metrics (Duration & CPU Time)
    _render_complexity_scatter(
        img_size_mb, layers, os_mask, multi_mask, labels,
        y_c=np.array([float(r["cold_dur_mean_s"]) for r in rows]),
        sd_c=np.array([float(r["cold_dur_sd_s"]) for r in rows]),
        y_w=np.array([float(r["warm_dur_mean_s"]) for r in rows]),
        sd_w=np.array([float(r["warm_dur_sd_s"]) for r in rows]),
        cold_fit=fits[("duration_s", "cold")],
        warm_fit=fits[("duration_s", "warm")],
        ylabel="Mean Scan Duration (seconds)",
        title="Unpacked Image Size vs. Scan Duration",
        basename="fig5a_complexity_duration",
    )

    _render_complexity_scatter(
        img_size_mb, layers, os_mask, multi_mask, labels,
        y_c=np.array([float(r["cold_cpu_mean_s"]) for r in rows]),
        sd_c=np.array([float(r["cold_cpu_sd_s"]) for r in rows]),
        y_w=np.array([float(r["warm_cpu_mean_s"]) for r in rows]),
        sd_w=np.array([float(r["warm_cpu_sd_s"]) for r in rows]),
        cold_fit=fits[("cpu_s", "cold")],
        warm_fit=fits[("cpu_s", "warm")],
        ylabel="Total CPU Time (seconds)",
        title="Unpacked Image Size vs. CPU Consumption",
        basename="fig5c_complexity_cpu",
    )


# ==============================================================================
# FIGURE 6: Defense-in-Depth Guidelines for Combining Static and Dynamic Security Controls Across the Container Lifecycle
# ==============================================================================
def plot_integrated_framework():
    fig, ax = plt.subplots(figsize=(TEXTWIDTH_IN, 5.6))
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 64)
    ax.axis("off")

    ax.text(
        50, 61.6,
        "Guidelines for Combining Static and Dynamic Security Measures",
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
        "Cross-Cutting Foundation: Trust Boundaries & Least Privilege (Section 6.3)",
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
