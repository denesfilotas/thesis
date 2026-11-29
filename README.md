# Static and Dynamic Software Testing Tools in Container Security

Experimental testbed, benchmarking scripts, evaluation pipeline, and figure generators for the MSc thesis *"Static and Dynamic Software Testing Tools in Container Security"*

## Repository Structure

```text
├── manifests/                  # Kubernetes manifests for Trivy, Falco, and S01-S20 target workloads
├── scripts/
│   ├── run_trivy_benchmark.sh  # Cold/warm Trivy image scan benchmarks (cgroup v2 telemetry)
│   ├── run_trivy_k8s_job.sh    # Live Kubernetes cluster misconfiguration audit benchmarks
│   ├── run_dynamic_attacks.sh  # Execution of S11-S20 scenarios, stress-ng load, and Falco telemetry
│   ├── evaluate_thesis_results.py  # Parses raw logs/JSONs and exports CSV summaries & OLS fits
│   └── generate_thesis_charts.py   # Generates publication-ready PDF/PNG figures from data/results/
├── data/
│   ├── static/                 # Raw Trivy vulnerability, secret, and misconfiguration JSON outputs
│   ├── dynamic/                # Falco JSON alert streams and internal metrics snapshots
│   ├── metrics/                # Raw cgroup v2 CPU/memory benchmark CSVs
│   ├── attacks/                # Phase timestamps for dynamic evaluation windows
│   └── results/                # Aggregated tables, confusion matrices, and regression fits
└── thesis/
    └── figures/                # Exported vector PDF and 300-DPI PNG figures
```

## Images used

Trivy and Falco images are pinned to SHA256 digests in the manifests. Target images are pinned to tags for simplicity, with the exact pullable digests listed below.

| Target Image (Tag) | Scenarios | Pullable Image Digest |
| --- | --- | --- |
| `madhuakula/k8s-goat-build-code:latest` | S01 | `docker.io/madhuakula/k8s-goat-build-code@sha256:0636439aab959e81b520574e6998c1847a84a4b9705708e68ab3923cb34c6520` |
| `ubuntu:jammy-20260509` | S02 | `docker.io/library/ubuntu@sha256:4f838adc7181d9039ac795a7d0aba05a9bd9ecd480d294483169c5def983b64d` |
| `ghcr.io/christophetd/log4shell-vulnerable-app:latest` | S03 | `ghcr.io/christophetd/log4shell-vulnerable-app@sha256:6f88430688108e512f7405ac3c73d47f5c370780b94182854ea2cddc6bd59929` |
| `ubuntu:18.04` | S04 | `docker.io/library/ubuntu@sha256:152dc042452c496007f07ca9127571cb9c29697f42acbfad72324b2bb2e43c98` |
| `node:20.18-alpine` | S05 | `docker.io/library/node@sha256:053c1d99e608fe9fa0db6821edd84276277c0a663cd181f4a3e59ee20f5f07ea` |
| `docker:27.5-dind` | S06 | `docker.io/library/docker@sha256:aa3df78ecf320f5fafdce71c659f1629e96e9de0968305fe1de670e0ca9176ce` |
| `alpine:3.23` | S07–S09, S11–S15 | `docker.io/library/alpine@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2` |
| `curlimages/curl:8.11.1` | S10 | `docker.io/curlimages/curl@sha256:c1fe1679c34d9784c1b0d1e5f62ac0a79fca01fb6377cdd33e90473c6f9f9a69` |
| `registry.k8s.io/pause:3.10` | S16 | `registry.k8s.io/pause@sha256:ee6521f290b2168b6e0935a181d4cff9be1ac3f505666ef0e3c98fae8199917a` |
| `nginxinc/nginx-unprivileged:1.29-alpine` | S17–S18 | `docker.io/nginxinc/nginx-unprivileged@sha256:0c79d56aee561a1d81c63f00eee5fb5fe29279560cdc55e91425133104c7fbe6` |
| `redis:7.4-alpine` | S19 | `docker.io/library/redis@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe` |
| `busybox:1.37` | S20 | `docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec` |

## Prerequisites

* **Cluster & Runtime:** Minikube (`v1.39.0`) with `containerd` (`discard_unpacked_layers = false`) and Linux `cgroups v2`
* **Security Tools:** Trivy (`v0.76.2`) and Falco (`v0.45.1`, `modern_bpf` driver)
* **Python (`3.10+`):** `numpy`, `matplotlib`
* Bash environment with the `jq` command present. Tested with `git bash` on Windows.

## Reproducing the Evaluation & Figures

1. **Run Benchmarks (on Minikube cluster):**
   ```bash
   kubectl apply -f manifests/
   bash scripts/run_trivy_benchmark.sh
   bash scripts/run_trivy_k8s_job.sh
   bash scripts/run_dynamic_attacks.sh
   ```

2. **Aggregate Metrics & Compute Confusion Matrices:**
   ```bash
   python3 scripts/evaluate_thesis_results.py
   ```
   Exports summary tables (`trivy_performance_summary.csv`, `image_complexity_metrics.csv`, `trivy_complexity_fits.csv`, `falco_phase_telemetry.csv`, `falco_stress_timeseries.csv`, `scenario_detection_matrix.csv`, and `confusion_matrices.csv`) to `data/results/`.

3. **Generate Thesis Figures:**
   ```bash
   python3 scripts/generate_thesis_charts.py
   ```
   Outputs vector PDF and 300-DPI PNG figures to `thesis/figures/`.
