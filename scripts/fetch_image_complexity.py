#!/usr/bin/env python3
"""
Fetches layer count, compressed size (MB), unpacked size (MB), and dependency
target counts for the 12 benchmark container images from OCI registries and
local frozen Trivy JSON reports.
"""

import csv
import glob
import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request

IMAGES = [
    "registry.k8s.io/pause:3.10",
    "busybox:1.37",
    "curlimages/curl:8.11.1",
    "redis:7.4-alpine",
    "alpine:3.23",
    "nginxinc/nginx-unprivileged:1.29-alpine",
    "ubuntu:18.04",
    "ubuntu:jammy-20260509",
    "node:20.18-alpine",
    "madhuakula/k8s-goat-build-code:latest",
    "docker:27.5-dind",
    "ghcr.io/christophetd/log4shell-vulnerable-app:latest",
]

ACCEPT_HEADERS = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])

# Fallback context for Windows Python SSL root-store issues on auth.docker.io
UNVERIFIED_SSL = ssl._create_unverified_context()


def open_url(req_or_url, timeout=20):
    try:
        return urllib.request.urlopen(req_or_url, timeout=timeout)
    except urllib.error.URLError as e:
        if isinstance(e.reason, ssl.SSLCertVerificationError):
            return urllib.request.urlopen(req_or_url, timeout=timeout, context=UNVERIFIED_SSL)
        raise


def parse_image_ref(ref: str):
    if ":" in ref.split("/")[-1]:
        repo_part, tag = ref.rsplit(":", 1)
    else:
        repo_part, tag = ref, "latest"

    parts = repo_part.split("/")
    if len(parts) == 1:
        registry, repo = "registry-1.docker.io", f"library/{parts[0]}"
    elif "." in parts[0] or ":" in parts[0]:
        registry, repo = parts[0], "/".join(parts[1:])
    else:
        registry, repo = "registry-1.docker.io", repo_part
    return registry, repo, tag


def fetch_manifest(registry: str, repo: str, reference: str, token: str = None):
    url = f"https://{registry}/v2/{repo}/manifests/{reference}"
    headers = {"Accept": ACCEPT_HEADERS}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(url, headers=headers)
    try:
        with open_url(req, timeout=20) as resp:
            return json.loads(resp.read().decode("utf-8")), token
    except urllib.error.HTTPError as e:
        if e.code == 401 and not token:
            auth_hdr = e.headers.get("WWW-Authenticate", "")
            params = dict(
                item.split("=", 1)
                for item in auth_hdr.replace("Bearer ", "").split(",")
                if "=" in item
            )
            realm = params["realm"].strip('"')
            query = urllib.parse.urlencode({
                k: v.strip('"') for k, v in params.items() if k != "realm"
            })
            with open_url(f"{realm}?{query}", timeout=20) as tresp:
                new_token = json.loads(tresp.read().decode("utf-8")).get("token")
            return fetch_manifest(registry, repo, reference, new_token)
        raise


def get_local_trivy_stats(image_ref: str, static_dir: str = "data/static"):
    """Reads frozen Trivy JSON output (if present) for exact DiffIDs, unpacked size & targets."""
    short_ref = image_ref.replace(":latest", "")
    base_name = short_ref.split("/")[-1].split(":")[0]
    for path in sorted(glob.glob(os.path.join(static_dir, "*.json"))):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            artifact = data.get("ArtifactName", "")
            if base_name in artifact or base_name in os.path.basename(path):
                meta = data.get("Metadata", {})
                diff_ids = meta.get("DiffIDs", [])
                unpacked_mb = meta.get("Size", 0) / (1024 * 1024)
                results = data.get("Results") or []
                targets = len(results)
                ecosystems = sorted({r.get("Type", "") for r in results if r.get("Type")})
                return len(diff_ids), unpacked_mb, targets, "+".join(ecosystems) or "none"
        except Exception:
            continue
    return None, None, None, "N/A"


def main():
    rows = []
    print(f"{'Image':<44} | {'Layers':>6} | {'Comp. MB':>9} | {'Unpack MB':>9} | {'Targets':>7} | {'Ecosystems'}")
    print("-" * 106)

    for img in IMAGES:
        registry, repo, tag = parse_image_ref(img)
        local_layers, unpacked_mb, targets, ecosystems = get_local_trivy_stats(img)

        try:
            manifest, token = fetch_manifest(registry, repo, tag)
            if "manifests" in manifest:
                amd64 = next(
                    (
                        m for m in manifest["manifests"]
                        if m.get("platform", {}).get("architecture") == "amd64"
                        and m.get("platform", {}).get("os") == "linux"
                    ),
                    manifest["manifests"][0],
                )
                manifest, _ = fetch_manifest(registry, repo, amd64["digest"], token)

            layers = manifest.get("layers", [])
            layer_count = len(layers)
            comp_mb = round(sum(l.get("size", 0) for l in layers) / (1024 * 1024), 2)
        except Exception:
            # Fallback if a rolling/snapshot tag is no longer on the remote registry
            layer_count = local_layers if local_layers is not None else 0
            comp_mb = None

        comp_str = f"{comp_mb:.2f}" if comp_mb is not None else "N/A"
        unp_str = f"{unpacked_mb:.2f}" if unpacked_mb else "N/A"
        print(f"{img:<44} | {layer_count:>6} | {comp_str:>9} | {unp_str:>9} | {str(targets or '-'):>7} | {ecosystems}")

        rows.append({
            "image": img,
            "registry": registry,
            "layers": layer_count,
            "compressed_mb": comp_mb if comp_mb is not None else "",
            "unpacked_mb": round(unpacked_mb, 2) if unpacked_mb else "",
            "trivy_scan_targets": targets if targets is not None else "",
            "ecosystems": ecosystems,
        })

    os.makedirs("data/results", exist_ok=True)
    out_csv = "data/results/image_complexity_metrics.csv"
    with open(out_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)
    print(f"\n[✓] Saved complexity metrics to {out_csv}")


if __name__ == "__main__":
    main()
