#!/usr/bin/env bash
set -euo pipefail

# Prevent Git Bash / MSYS from translating Unix paths to Windows paths
export MSYS_NO_PATHCONV=1

TOTAL_ROUNDS=10
COLD_ROUNDS=5
mkdir -p data/static data/metrics

RAW_CSV="data/metrics/trivy_benchmarks.csv"
AGG_CSV="data/metrics/trivy_benchmarks_summary.csv"

# Discover all unique target images in the namespace
TARGET_IMAGES=$(kubectl get pods -n thesis-targets -o jsonpath='{.items[*].spec.containers[*].image}' | tr ' ' '\n' | sort -u)

echo "[*] Target images to evaluate across ${TOTAL_ROUNDS} rounds (1-${COLD_ROUNDS} Cold, $((COLD_ROUNDS + 1))-${TOTAL_ROUNDS} Warm):"
echo "$TARGET_IMAGES"
echo ""

# Matches the exact schema expected by scripts/evaluate_thesis_results.py
echo "image,mode,run,duration_seconds,peak_memory_mb,total_cpu_seconds" > "$RAW_CSV"

reset_and_init_dbs() {
  local job_name="trivy-cache-init"
  kubectl delete job "$job_name" -n default --ignore-not-found > /dev/null 2>&1

  echo -n "[*] Clearing and re-populating Trivy DBs... "
  cat <<EOF | kubectl apply -f - > /dev/null
apiVersion: batch/v1
kind: Job
metadata:
  name: ${job_name}
  namespace: default
spec:
  backoffLimit: 1
  ttlSecondsAfterFinished: 60
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: cache-init
          image: aquasec/trivy:latest
          imagePullPolicy: IfNotPresent
          command: ["/bin/sh", "-c"]
          args:
            - |
              rm -rf /root/.cache/*
              trivy image --cache-dir /root/.cache --download-db-only
              trivy image --cache-dir /root/.cache --download-java-db-only
          volumeMounts:
            - name: trivy-cache
              mountPath: /root/.cache/
      volumes:
        - name: trivy-cache
          persistentVolumeClaim:
            claimName: trivy-cache-pvc
EOF

  kubectl wait --for=condition=complete "job/${job_name}" -n default --timeout=300s > /dev/null
  kubectl delete job "$job_name" -n default --ignore-not-found > /dev/null 2>&1
  echo Done.
}

clear_cache() {
  local round_num="$1"
  local job_name="trivy-cache-init-r${round_num}"
  kubectl delete job "$job_name" -n default --ignore-not-found > /dev/null 2>&1

  echo -n "  [INIT] Clearing Trivy scan cache... "
  cat <<EOF | kubectl apply -f - > /dev/null
apiVersion: batch/v1
kind: Job
metadata:
  name: ${job_name}
  namespace: default
spec:
  backoffLimit: 1
  ttlSecondsAfterFinished: 60
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: cache-init
          image: aquasec/trivy:latest
          imagePullPolicy: IfNotPresent
          command: ["/bin/sh", "-c"]
          args:
            - |
              trivy --cache-dir /root/.cache clean --scan-cache
          volumeMounts:
            - name: trivy-cache
              mountPath: /root/.cache/
      volumes:
        - name: trivy-cache
          persistentVolumeClaim:
            claimName: trivy-cache-pvc
EOF

  kubectl wait --for=condition=complete "job/${job_name}" -n default --timeout=300s > /dev/null
  kubectl delete job "$job_name" -n default --ignore-not-found > /dev/null 2>&1
  echo Done.
}

reset_and_init_dbs
echo "[✓] All DBs initialized. Starting benchmark..."

for ROUND in $(seq 1 "$TOTAL_ROUNDS"); do
  if [ "$ROUND" -le "$COLD_ROUNDS" ]; then
    MODE="cold"
    MODE_RUN="$ROUND"
    echo "=========================================================="
    echo "[*] ROUND ${ROUND}/${TOTAL_ROUNDS} [COLD RUN ${MODE_RUN}/${COLD_ROUNDS}]"
    echo "=========================================================="
    clear_cache "$ROUND"
  else
    MODE="warm"
    MODE_RUN=$((ROUND - COLD_ROUNDS))
    echo "=========================================================="
    echo "[*] ROUND ${ROUND}/${TOTAL_ROUNDS} [WARM RUN ${MODE_RUN}/$((TOTAL_ROUNDS - COLD_ROUNDS))]"
    echo "=========================================================="
  fi

  for IMG in $TARGET_IMAGES; do
    SAFE_NAME=$(echo "$IMG" | sed 's|[/.:@]\+|-|g' | tr '[:upper:]' '[:lower:]' | cut -c 1-46 | sed 's/^-\|-$//')
    JOB_NAME="trivy-${SAFE_NAME}-rnd${ROUND}"
    IMG_CANON_NAME=$(echo $IMG | awk '{
      img = $0
      if (img !~ /[:@]/) img = img ":latest"
      n = split(img, parts, "/")
      if (n == 1) print "docker.io/library/" img
      else if (parts[1] !~ /[.:]/ && parts[1] != "localhost") print "docker.io/" img
      else print img
    }')

    kubectl delete job "$JOB_NAME" -n default --ignore-not-found > /dev/null 2>&1

    cat <<EOF | kubectl apply -f - > /dev/null
apiVersion: batch/v1
kind: Job
metadata:
  name: ${JOB_NAME}
  namespace: default
  labels:
    app: trivy-benchmark
    benchmark-target: "${SAFE_NAME}"
    benchmark-mode: "${MODE}"
    benchmark-round: "${ROUND}"
spec:
  backoffLimit: 0
  ttlSecondsAfterFinished: 600
  template:
    metadata:
      labels:
        job-name: ${JOB_NAME}
        app: trivy-benchmark
    spec:
      restartPolicy: Never
      containers:
        - name: trivy-scanner
          image: aquasec/trivy:latest
          imagePullPolicy: IfNotPresent
          command: ["/bin/sh", "-c"]
          env:
            - name: CONTAINERD_NAMESPACE
              value: "k8s.io"
          args:
            - |
              START=\$(awk '{print \$1}' /proc/uptime)

              trivy image --cache-dir /root/.cache --skip-db-update --skip-java-db-update --quiet --format json \
                --scanners vuln,secret,misconfig \
                --image-src containerd \
                --output /tmp/scan.json "${IMG_CANON_NAME}"
              STATUS=\$?

              END=\$(awk '{print \$1}' /proc/uptime)
              DURATION=\$(awk "BEGIN {printf \"%.2f\", (\$END - \$START)}")

              PEAK_BYTES=\$(cat /sys/fs/cgroup/memory.peak 2>/dev/null || cat /sys/fs/cgroup/memory/memory.max_usage_in_bytes)
              CPU_SEC=0
              if [ -f /sys/fs/cgroup/cpu.stat ]; then
                CPU_USEC=\$(awk '/usage_usec/ {print \$2}' /sys/fs/cgroup/cpu.stat)
                CPU_SEC=\$(awk "BEGIN {printf \"%.4f\", \$CPU_USEC / 1000000}")
              elif [ -f /sys/fs/cgroup/cpuacct/cpuacct.usage ]; then
                CPU_NSEC=\$(cat /sys/fs/cgroup/cpuacct/cpuacct.usage)
                CPU_SEC=\$(awk "BEGIN {printf \"%.4f\", \$CPU_NSEC / 1000000000}")
              fi
              PEAK_MB=\$(awk "BEGIN {printf \"%.2f\", \$PEAK_BYTES / 1024 / 1024}")

              cat /tmp/scan.json
              echo ""
              echo "===TRIVY_METRICS_START==="
              echo "BENCHMARK_METRIC DURATION=\${DURATION} PEAK_MB=\${PEAK_MB} CPU_SEC=\${CPU_SEC}"

              exit \$STATUS
          resources:
            requests:
              cpu: "500m"
              memory: "512Mi"
            limits:
              cpu: "2000m"
              memory: "2048Mi"
          volumeMounts:
            - name: trivy-cache
              mountPath: /root/.cache/
            - name: containerd-socket
              mountPath: /run/containerd/containerd.sock
              readOnly: true
            - name: containerd-data
              mountPath: /var/lib/containerd
              readOnly: true
      volumes:
        - name: trivy-cache
          persistentVolumeClaim:
            claimName: trivy-cache-pvc
        - name: containerd-socket
          hostPath:
            path: /run/containerd/containerd.sock
            type: Socket
        - name: containerd-data
          hostPath:
            path: /var/lib/containerd
            type: Directory
EOF

    kubectl wait --for=condition=complete "job/${JOB_NAME}" -n default --timeout=300s > /dev/null
    RAW_LOG=$(kubectl logs "job/${JOB_NAME}" -n default)
    kubectl delete job "$JOB_NAME" -n default --ignore-not-found > /dev/null 2>&1

    # Save clean vulnerability/secret JSON report on Round 1
    if [ "$ROUND" -eq 1 ]; then
      echo "$RAW_LOG" | sed '/===TRIVY_METRICS_START===/,$d' > "data/static/${SAFE_NAME}.json"
    fi

    STATS_LINE=$(echo "$RAW_LOG" | grep "^BENCHMARK_METRIC" || echo "")
    if [ -n "$STATS_LINE" ]; then
      DURATION=$(echo "$STATS_LINE" | sed -n 's/.*DURATION=\([^ ]*\).*/\1/p')
      PEAK_MEM=$(echo "$STATS_LINE" | sed -n 's/.*PEAK_MB=\([^ ]*\).*/\1/p')
      TOTAL_CPU=$(echo "$STATS_LINE" | sed -n 's/.*CPU_SEC=\([^ ]*\).*/\1/p')
    else
      DURATION="0.00"
      PEAK_MEM="0.00"
      TOTAL_CPU="0.00"
    fi

    echo "${IMG},${MODE},${MODE_RUN},${DURATION},${PEAK_MEM},${TOTAL_CPU}" >> "$RAW_CSV"
    printf "  [%-4s %d/5] %-42s | Dur=%6ss | RAM=%7sMB | CPU=%7ss\n" \
      "${MODE^^}" "${MODE_RUN}" "${IMG}" "${DURATION}" "${PEAK_MEM}" "${TOTAL_CPU}"
  done
done

# Compute Mean and Sample Standard Deviation (N-1) per image and mode
awk -F',' '
NR == 1 { next }
{
  key = $1 "|" $2
  n[key]++
  dur_s[key] += $4; dur_sq[key] += ($4 * $4)
  mem_s[key] += $5; mem_sq[key] += ($5 * $5)
  cpu_s[key] += $6; cpu_sq[key] += ($6 * $6)
}
END {
  print "image,mode,runs,duration_mean_s,duration_sd_s,peak_mem_mean_mb,peak_mem_sd_mb,cpu_mean_s,cpu_sd_s"
  for (key in n) {
    split(key, parts, "|")
    img = parts[1]; mode = parts[2]
    c = n[key]
    dm = dur_s[key] / c
    mm = mem_s[key] / c
    cm = cpu_s[key] / c

    dv = (c > 1) ? (dur_sq[key] - (dur_s[key]^2)/c) / (c - 1) : 0
    mv = (c > 1) ? (mem_sq[key] - (mem_s[key]^2)/c) / (c - 1) : 0
    cv = (c > 1) ? (cpu_sq[key] - (cpu_s[key]^2)/c) / (c - 1) : 0

    dsd = (dv > 0) ? sqrt(dv) : 0
    msd = (mv > 0) ? sqrt(mv) : 0
    csd = (cv > 0) ? sqrt(cv) : 0

    printf "%s,%s,%d,%.2f,%.2f,%.2f,%.2f,%.4f,%.4f\n", img, mode, c, dm, dsd, mm, msd, cm, csd
  }
}
' "$RAW_CSV" | (read -r header; echo "$header"; sort) > "$AGG_CSV"

echo ""
echo "[✓] All ${TOTAL_ROUNDS} rounds complete."
echo "    Raw runs:  ${RAW_CSV}"
echo "    Mean ± SD: ${AGG_CSV}"
