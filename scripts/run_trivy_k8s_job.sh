#!/usr/bin/env bash
set -euo pipefail
export MSYS_NO_PATHCONV=1

ITERATIONS=5
TARGET_NS="thesis-targets"

mkdir -p data/static data/metrics

RAW_CSV="data/metrics/trivy_k8s_benchmarks.csv"
AGG_CSV="data/metrics/trivy_k8s_benchmarks_summary.csv"
JSON_OUT="data/static/k8s_live_misconfig.json"

echo "target,run,duration_seconds,peak_memory_mb,total_cpu_seconds" > "$RAW_CSV"

# Ensure read-only ServiceAccount exists for namespace audit
kubectl create serviceaccount trivy-auditor -n default --dry-run=client -o yaml | kubectl apply -f - > /dev/null
kubectl create clusterrolebinding trivy-auditor-view \
  --clusterrole=view \
  --serviceaccount=default:trivy-auditor \
  --dry-run=client -o yaml | kubectl apply -f - > /dev/null

echo "[*] Running ${ITERATIONS}-iteration Trivy K8s manifest audit on '${TARGET_NS}'..."

for RUN in $(seq 1 "$ITERATIONS"); do
  JOB_NAME="trivy-k8s-audit-r${RUN}"
  kubectl delete job "$JOB_NAME" -n default --ignore-not-found > /dev/null 2>&1

  cat <<EOF | kubectl apply -f - > /dev/null
apiVersion: batch/v1
kind: Job
metadata:
  name: ${JOB_NAME}
  namespace: default
  labels:
    app: trivy-k8s-benchmark
spec:
  backoffLimit: 0
  ttlSecondsAfterFinished: 600
  template:
    spec:
      serviceAccountName: trivy-auditor
      restartPolicy: Never
      containers:
        - name: trivy-k8s
          image: aquasec/trivy:latest
          imagePullPolicy: IfNotPresent
          command: ["/bin/sh", "-c"]
          args:
            - |
              START=\$(awk '{print \$1}' /proc/uptime)

              trivy k8s --report all \
                --scanners misconfig \
                --include-namespaces ${TARGET_NS} \
                --format json \
                --output /tmp/k8s_scan.json 2>/tmp/trivy.err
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

              if [ -f /tmp/k8s_scan.json ]; then
                cat /tmp/k8s_scan.json
              else
                echo "{}"
                cat /tmp/trivy.err >&2
              fi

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
      volumes:
        - name: trivy-cache
          persistentVolumeClaim:
            claimName: trivy-cache-pvc
EOF

  kubectl wait --for=condition=complete "job/${JOB_NAME}" -n default --timeout=180s > /dev/null
  RAW_LOG=$(kubectl logs "job/${JOB_NAME}" -n default)
  kubectl delete job "$JOB_NAME" -n default --ignore-not-found > /dev/null 2>&1

  if [ "$RUN" -eq 1 ]; then
    echo "$RAW_LOG" | sed '/===TRIVY_METRICS_START===/,$d' > "$JSON_OUT"
  fi

  STATS_LINE=$(echo "$RAW_LOG" | grep "^BENCHMARK_METRIC" || echo "")
  DURATION=$(echo "$STATS_LINE" | sed -n 's/.*DURATION=\([^ ]*\).*/\1/p')
  PEAK_MEM=$(echo "$STATS_LINE" | sed -n 's/.*PEAK_MB=\([^ ]*\).*/\1/p')
  TOTAL_CPU=$(echo "$STATS_LINE" | sed -n 's/.*CPU_SEC=\([^ ]*\).*/\1/p')

  echo "k8s-namespace:${TARGET_NS},${RUN},${DURATION},${PEAK_MEM},${TOTAL_CPU}" >> "$RAW_CSV"
  printf "  [Run %d/%d] k8s:%-18s | Dur=%6ss | RAM=%7sMB | CPU=%7ss\n" \
    "$RUN" "$ITERATIONS" "$TARGET_NS" "$DURATION" "$PEAK_MEM" "$TOTAL_CPU"
done

awk -F',' '
NR == 1 { next }
{
  n++; dur_s += $3; dur_sq += ($3*$3); mem_s += $4; mem_sq += ($4*$4); cpu_s += $5; cpu_sq += ($5*$5)
}
END {
  dm = dur_s/n; mm = mem_s/n; cm = cpu_s/n
  dsd = (n>1 && (dur_sq - dur_s^2/n)>0) ? sqrt((dur_sq - dur_s^2/n)/(n-1)) : 0
  msd = (n>1 && (mem_sq - mem_s^2/n)>0) ? sqrt((mem_sq - mem_s^2/n)/(n-1)) : 0
  csd = (n>1 && (cpu_sq - cpu_s^2/n)>0) ? sqrt((cpu_sq - cpu_s^2/n)/(n-1)) : 0
  print "target,runs,duration_mean_s,duration_sd_s,peak_mem_mean_mb,peak_mem_sd_mb,cpu_mean_s,cpu_sd_s"
  printf "k8s-namespace:%s,%d,%.2f,%.2f,%.2f,%.2f,%.4f,%.4f\n", "'"$TARGET_NS"'", n, dm, dsd, mm, msd, cm, csd
}
' "$RAW_CSV" > "$AGG_CSV"

echo "[✓] Done. Summary saved to ${AGG_CSV} and JSON report to ${JSON_OUT}"