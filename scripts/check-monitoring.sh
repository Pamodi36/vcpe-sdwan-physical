#!/usr/bin/env bash
# Quick check of vcpe-monitoring on a CPE: service health, monitoring jobs, the
# values the Agent reads from InfluxDB, and recent warnings.
#
# Usage (from the repository root on the CPE):
#   sudo bash scripts/check-monitoring.sh
#
# Prints no secrets: /health and the jobs API contain no tokens or keys.
set -u

API="${MONITORING_API:-http://127.0.0.1:9100}"
MINUTES="${CHECK_MINUTES:-5}"

section() { printf '\n==== %s ====\n' "$1"; }

section "Containers"
docker ps --filter name=vcpe-monitoring --filter name=vcpe-agent --filter name=influxdb \
  --format 'table {{.Names}}\t{{.Status}}'

section "Monitoring health ($API/health)"
HEALTH="$(curl -s --max-time 5 "$API/health")" || HEALTH=""
if [ -z "$HEALTH" ]; then
  echo "vcpe-monitoring API not reachable on $API"
else
  printf '%s' "$HEALTH" | python3 -c '
import json, sys
h = json.load(sys.stdin)
print("status:", h.get("status"))
for problem in h.get("problems") or []:
    print("  problem:", problem)
print("jobs:", h.get("jobs"))
print("stamp reflector port:", h.get("stamp_reflector_port"), "| influx reachable:", h.get("influx_reachable"),
      "| clock synchronized:", h.get("clock_synchronized"), "| latency basis:", h.get("latency_basis"))
issues = h.get("jobs_with_issues") or []
if issues:
    print("jobs with issues:")
    for item in issues:
        print("  -", item.get("job"), "[" + str(item.get("state")) + "]:", item.get("issue"))
'
fi

section "Monitoring jobs (last sample of each job)"
JOBS="$(curl -s --max-time 5 "$API/api/v1/monitoring/jobs")" || JOBS=""
if [ -n "$JOBS" ]; then
  printf '%s' "$JOBS" | python3 -c '
import json, sys
items = json.load(sys.stdin).get("items", [])
if not items:
    print("no jobs: has the Agent created them? (docker compose restart vcpe-agent)")
fmt = "{:<24} {:<13} {:<12} {:<16} {:>9} {:>8} {:>7} {:>10} {:>8}"
print(fmt.format("job", "interface", "state", "source", "lat(ms)", "jit(ms)", "loss%", "bw(kbps)", "probes"))
for job in sorted(items, key=lambda j: j["job_key"]):
    s = job.get("last_sample") or {}
    def v(name):
        value = s.get(name)
        return "-" if value is None else f"{value:g}"
    sent, received = s.get("active_probe_count"), s.get("received_probe_count")
    probes = "-" if sent is None else "%s/%s" % (received, sent)
    print(fmt.format(job["job_key"][:24], job["interface"], str(job.get("state")), str(s.get("metric_source") or "-")[:16],
                     v("latency_ms"), v("jitter_ms"), v("loss_percent"), v("available_bandwidth_kbps"), probes))
'
fi

section "Values the Agent reads from InfluxDB (newest per field, last ${MINUTES} min)"
docker exec influxdb influx query "
from(bucket: \"vcpe\")
  |> range(start: -${MINUTES}m)
  |> filter(fn: (r) => r._measurement == \"sdwan_flow_metrics\" or r._measurement == \"sdwan_tunnel_metrics\")
  |> filter(fn: (r) => r._field == \"latency_ms\" or r._field == \"jitter_ms\" or r._field == \"loss_percent\" or r._field == \"available_bandwidth_kbps\")
  |> last()
  |> group()
  |> keep(columns: [\"_time\", \"_measurement\", \"flow_id\", \"wan_link\", \"tunnel_id\", \"_field\", \"_value\"])
" 2>&1 | tail -n +1

section "Monitoring warnings (last 10 min)"
docker logs --since 10m vcpe-monitoring 2>&1 | grep -E "WARNING|ERROR" | tail -n 15
