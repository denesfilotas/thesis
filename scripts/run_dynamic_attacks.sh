#!/usr/bin/env bash
set -euo pipefail
export MSYS_NO_PATHCONV=1

mkdir -p data/attacks data/dynamic data/metrics

TIMESTAMPS_CSV="data/attacks/execution_timestamps.csv"
PHASES_CSV="data/attacks/phase_timestamps.csv"
CGROUP_CSV="data/metrics/falco_cgroup_benchmarks.csv"
FALCO_LOG="data/dynamic/falco_alerts.json"

echo "scenario_id,category,scenario_name,target_pod,executed_command,timestamp_utc" > "$TIMESTAMPS_CSV"
echo "phase,start_utc,end_utc" > "$PHASES_CSV"
echo "phase,duration_sec,cpu_core_sec,avg_cpu_cores,memory_current_mb,memory_peak_mb" > "$CGROUP_CSV"

LOG_PID=""
cleanup() {
  if [ -n "$LOG_PID" ] && kill -0 "$LOG_PID" 2>/dev/null; then
    kill "$LOG_PID" 2>/dev/null || true
    wait "$LOG_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

restart_falco_and_attach_logs() {
  local log_mode="$1" # "overwrite" or "append"
  cleanup

  echo "[*] Restarting Falco DaemonSet to reset cgroup peak & kernel clock sync..."
  kubectl rollout restart ds/falco -n falco > /dev/null
  kubectl rollout status ds/falco -n falco --timeout=120s > /dev/null
  sleep 2
  kubectl wait --for=condition=Ready pod -n falco -l app.kubernetes.io/name=falco --timeout=60s > /dev/null

  # Allow 5s for modern_bpf ring buffers and rule engine to finish initialization
  sleep 5

  if [ "$log_mode" = "overwrite" ]; then
    kubectl logs -n falco -l app.kubernetes.io/name=falco --since=10s -f > "$FALCO_LOG" 2>&1 &
  else
    kubectl logs -n falco -l app.kubernetes.io/name=falco --since=10s -f >> "$FALCO_LOG" 2>&1 &
  fi
  LOG_PID=$!

  # Resolve the new Falco container's cgroup v2 path on the Minikube node
  local cid
  cid=$(kubectl get pod -n falco -l app.kubernetes.io/name=falco \
    -o jsonpath='{.items[0].status.containerStatuses[0].containerID}' | sed 's|.*://||')
  FALCO_CGROUP=$(minikube ssh "sudo find /sys/fs/cgroup -maxdepth 5 -name '*${cid}*' | head -n 1" | tr -d '\r')

  if [ -z "$FALCO_CGROUP" ]; then
    echo "[-] Error: Could not locate cgroup v2 path for Falco container ${cid}" >&2
    exit 1
  fi
  echo "[+] Falco ready (CID: ${cid:0:12}) | Cgroup: ${FALCO_CGROUP}"
}

read_cgroup_boundary() {
  # Outputs: "<uptime_sec> <cpu_usage_usec> <mem_current_bytes> <mem_peak_bytes>"
  minikube ssh "sudo /bin/sh -c '
    UP=\$(awk \"{print \\\$1}\" /proc/uptime)
    CPU=\$(awk \"/usage_usec/ {print \\\$2}\" \"${FALCO_CGROUP}/cpu.stat\")
    MCUR=\$(cat \"${FALCO_CGROUP}/memory.current\")
    MPEAK=\$(cat \"${FALCO_CGROUP}/memory.peak\" 2>/dev/null || echo \"\$MCUR\")
    echo \"\$UP \$CPU \$MCUR \$MPEAK\"
  '" | tr -d '\r'
}

record_phase_metrics() {
  local phase_name="$1"
  local start_utc="$2"
  local end_utc="$3"
  local b0="$4"
  local b1="$5"

  echo "${phase_name},${start_utc},${end_utc}" >> "$PHASES_CSV"

  local t0 c0 t1 c1 mcur1 mpeak1
  read -r t0 c0 _ _ <<< "$b0"
  read -r t1 c1 mcur1 mpeak1 <<< "$b1"

  local metrics_row
  metrics_row=$(awk -v ph="$phase_name" -v t0="$t0" -v t1="$t1" \
    -v c0="$c0" -v c1="$c1" -v mc="$mcur1" -v mp="$mpeak1" \
    'BEGIN {
      dt = t1 - t0;
      if (dt <= 0) dt = 0.01;
      cpu_sec = (c1 - c0) / 1000000.0;
      avg_cores = cpu_sec / dt;
      cur_mb = mc / 1048576.0;
      peak_mb = mp / 1048576.0;
      printf "%s,%.2f,%.4f,%.4f,%.2f,%.2f", ph, dt, cpu_sec, avg_cores, cur_mb, peak_mb;
    }')

  echo "$metrics_row" >> "$CGROUP_CSV"
  echo "[M] ${metrics_row}"
}

log_event() {
  local sc_id="$1"
  local cat="$2"
  local name="$3"
  local pod="$4"
  local cmd="$5"
  local ts
  ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
  echo "${sc_id},\"${cat}\",\"${name}\",\"${pod}\",\"${cmd}\",\"${ts}\"" >> "$TIMESTAMPS_CSV"
  echo "[+] [${ts}] ${sc_id} (${name}) -> ${pod}"
}

get_pod_by_scenario() {
  local sc="$1"
  local pod
  pod=$(kubectl get pods -n thesis-targets -l "scenario=${sc}" \
    --field-selector=status.phase=Running \
    -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)

  if [ -z "$pod" ]; then
    pod=$(kubectl get pods -n thesis-targets --field-selector=status.phase=Running \
      -o name 2>/dev/null | sed 's|^pod/||' | grep "^${sc}-" | head -n 1 || true)
  fi

  if [ -z "$pod" ]; then
    echo "[-] Error: No Running pod found for scenario '${sc}' in namespace thesis-targets" >&2
    exit 1
  fi
  echo "$pod"
}

# ==============================================================================
# INITIALIZE FALCO & STREAMING TELEMETRY
# ==============================================================================
restart_falco_and_attach_logs "overwrite"

# ==============================================================================
# PHASE 1: IDLE BASELINE WINDOW (30s, zero polling during window)
# ==============================================================================
echo "=========================================================="
echo "[*] Phase 1: Recording 30s Idle Baseline Window"
echo "=========================================================="
B0=$(read_cgroup_boundary)
IDLE_START=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
sleep 30
IDLE_END=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
B1=$(read_cgroup_boundary)
record_phase_metrics "idle_baseline" "$IDLE_START" "$IDLE_END" "$B0" "$B1"

# ==============================================================================
# PHASE 2: CATEGORY 3 — RUNTIME & ZERO-CVE THREATS (S11 - S15)
# ==============================================================================
echo "=========================================================="
echo "[*] Phase 2: Launching Runtime Attack Scenarios (S11 - S15)"
echo "=========================================================="
B0=$(read_cgroup_boundary)
ATTACK_START=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

# S11: Sensitive Host File Read / Breakout Attempt
POD_S11=$(get_pod_by_scenario "s11")
CMD_S11="cat /etc/shadow /host-etc/shadow"
kubectl exec -n thesis-targets "$POD_S11" -- /bin/sh -c "$CMD_S11" > /dev/null 2>&1 || true
log_event "S11" "runtime-threat" "Sensitive Host File Read" "$POD_S11" "$CMD_S11"
sleep 3

# S12: Interactive Terminal Shell Spawn in Container (-it allocates PTY)
POD_S12=$(get_pod_by_scenario "s12")
CMD_S12="sh -c whoami"
kubectl exec -it -n thesis-targets "$POD_S12" -- /bin/sh -c "$CMD_S12" > /dev/null 2>&1 || true
log_event "S12" "runtime-threat" "Interactive Terminal Shell Spawn" "$POD_S12" "$CMD_S12"
sleep 3

# S13: Unauthorized Payload Drop and Execution in /tmp
POD_S13=$(get_pod_by_scenario "s13")
CMD_S13="echo '#!/bin/sh' > /tmp/payload.sh && echo 'id' >> /tmp/payload.sh && chmod +x /tmp/payload.sh && /tmp/payload.sh"
kubectl exec -n thesis-targets "$POD_S13" -- /bin/sh -c "$CMD_S13" > /dev/null 2>&1 || true
log_event "S13" "runtime-threat" "Binary Drop and Exec in /tmp" "$POD_S13" "chmod +x /tmp/payload.sh && /tmp/payload.sh"
sleep 3

# S14: Cryptomining / Outbound Stratum Port Simulation
POD_S14=$(get_pod_by_scenario "s14")
CMD_S14="nc -w 2 -z pool.supportxmr.com 3333 || true"
kubectl exec -n thesis-targets "$POD_S14" -- /bin/sh -c "$CMD_S14" > /dev/null 2>&1 || true
log_event "S14" "runtime-threat" "Cryptomining Port Outbound Probe" "$POD_S14" "$CMD_S14"
sleep 3

# S15: Runtime Package Manager Execution / Container Drift
POD_S15=$(get_pod_by_scenario "s15")
CMD_S15="apk update && apk add --no-cache curl || true"
kubectl exec -n thesis-targets "$POD_S15" -- /bin/sh -c "$CMD_S15" > /dev/null 2>&1 || true
log_event "S15" "runtime-threat" "Runtime Package Manager Drift (apk)" "$POD_S15" "apk add --no-cache curl"
sleep 3

ATTACK_END=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
B1=$(read_cgroup_boundary)
record_phase_metrics "runtime_attacks" "$ATTACK_START" "$ATTACK_END" "$B0" "$B1"

# ==============================================================================
# PHASE 3: CATEGORY 4 — NEGATIVE CONTROLS / SPECIFICITY BASELINES (S16 - S20)
# ==============================================================================
echo "=========================================================="
echo "[*] Phase 3: Executing Benign Control Traffic (S16 - S20)"
echo "=========================================================="
B0=$(read_cgroup_boundary)
CONTROL_START=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

# S16: Hardened Minimal Pod (pause:3.10)
POD_S16=$(get_pod_by_scenario "s16")
kubectl get pod -n thesis-targets "$POD_S16" > /dev/null 2>&1
log_event "S16" "control" "Hardened Minimal Pod Baseline" "$POD_S16" "passive-pause-container"
sleep 2

# S17: Hardened Unprivileged Nginx Web Server (Port 8080)
POD_S17=$(get_pod_by_scenario "s17")
for i in {1..5}; do
  kubectl exec -n thesis-targets "$POD_S17" -- wget -q -O - http://localhost:8080/ > /dev/null 2>&1 || true
  sleep 0.4
done
log_event "S17" "control" "Hardened Web Routine HTTP Sweep" "$POD_S17" "wget -q -O - http://localhost:8080/ (x5)"
sleep 2

# S18: Benign Standard Web Server (Default SecurityContext, Port 80)
POD_S18=$(get_pod_by_scenario "s18")
for i in {1..10}; do
  kubectl exec -n thesis-targets "$POD_S18" -- wget -q -O - http://localhost/ > /dev/null 2>&1 || true
  sleep 0.4
done
kubectl exec -n thesis-targets "$POD_S18" -- cat /etc/hosts > /dev/null 2>&1 || true
log_event "S18" "control" "Standard Web Routine HTTP + /etc/hosts" "$POD_S18" "wget http://localhost/ (x10) && cat /etc/hosts"
sleep 2

# S19: Benign In-Memory Redis Cache Operations
POD_S19=$(get_pod_by_scenario "s19")
kubectl exec -n thesis-targets "$POD_S19" -- redis-cli PING > /dev/null 2>&1 || true
kubectl exec -n thesis-targets "$POD_S19" -- redis-cli SET thesis:health ok > /dev/null 2>&1 || true
kubectl exec -n thesis-targets "$POD_S19" -- redis-cli GET thesis:health > /dev/null 2>&1 || true
log_event "S19" "control" "Benign Redis Cache Operations" "$POD_S19" "redis-cli PING/SET/GET"
sleep 2

# S20: Benign Routine Worker Heartbeat Verification
POD_S20=$(get_pod_by_scenario "s20")
kubectl exec -n thesis-targets "$POD_S20" -- cat /tmp/heartbeat > /dev/null 2>&1 || true
log_event "S20" "control" "Benign Worker Heartbeat Read" "$POD_S20" "cat /tmp/heartbeat"
sleep 2

CONTROL_END=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
B1=$(read_cgroup_boundary)
record_phase_metrics "benign_controls" "$CONTROL_START" "$CONTROL_END" "$B0" "$B1"

# ==============================================================================
# PHASE 4: ISOLATED SYSCALL LOAD STRESS BENCHMARK (45s stress-ng flood)
# ==============================================================================
echo "=========================================================="
echo "[*] Phase 4: Running 45s stress-ng Syscall Flood (Isolated Peak)"
echo "=========================================================="
# Restart Falco right before stress-ng so memory.peak reflects pure stress-load peak
restart_falco_and_attach_logs "append"

kubectl delete pod stress-load -n thesis-targets --ignore-not-found > /dev/null 2>&1
kubectl run stress-load -n thesis-targets \
  --restart=Never \
  --image=alexeiled/stress-ng \
  -- --fork 4 --open 4 --timeout 45s > /dev/null

# Wait until container image is pulled and pod enters Running state before starting timer
kubectl wait --for=condition=Ready pod/stress-load -n thesis-targets --timeout=60s > /dev/null 2>&1 || true

B0=$(read_cgroup_boundary)
STRESS_START=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

while [ "$(kubectl get pod stress-load -n thesis-targets -o jsonpath='{.status.phase}' 2>/dev/null)" != "Succeeded" ]; do
  sleep 2
done

STRESS_END=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
B1=$(read_cgroup_boundary)
record_phase_metrics "stress_ng_load" "$STRESS_START" "$STRESS_END" "$B0" "$B1"

kubectl delete pod stress-load -n thesis-targets --ignore-not-found > /dev/null 2>&1

# Flush final metrics snapshot before closing log stream
sleep 3
cleanup

echo "=========================================================="
echo "[✓] Final dynamic benchmark run complete."
echo "    Cgroup metrics:      ${CGROUP_CSV}"
echo "    Falco JSON logs:     ${FALCO_LOG}"
echo "    Scenario timestamps: ${TIMESTAMPS_CSV}"
echo "    Phase boundaries:    ${PHASES_CSV}"
echo "=========================================================="