#!/usr/bin/env bash
# Print the 1-line non-blocking Datadog Agent dual-shipping config for BYOC VPC shadow deployment.
# CRITICAL SAFETY GATE: `"is_reliable":false` is MANDATORY on additional log endpoints so that
# shadow VPC congestion or downtime NEVER backpressures or stalls primary Datadog production intake.
set -euo pipefail

SHADOW_VPC_HOST="${1:-${SHADOW_VPC_HOST:-10.0.10.50}}"
SHADOW_API_KEY="${SHADOW_API_KEY:-shadow-deterrent-vpc-only}"
SHADOW_LOGS_PORT="${SHADOW_LOGS_PORT:-10518}"
SHADOW_METRICS_PORT="${SHADOW_METRICS_PORT:-8282}"

LOGS_ENDPOINTS="[{\"api_key\":\"${SHADOW_API_KEY}\",\"host\":\"${SHADOW_VPC_HOST}\",\"port\":${SHADOW_LOGS_PORT},\"use_ssl\":false,\"is_reliable\":false}]"
METRICS_ENDPOINTS="{\"http://${SHADOW_VPC_HOST}:${SHADOW_METRICS_PORT}\":[\"${SHADOW_API_KEY}\"]}"

case "${2:-${SHADOW_OUTPUT_FORMAT:-oneline}}" in
  --oneline|oneline)
    printf "export DD_LOGS_CONFIG_ADDITIONAL_ENDPOINTS='%s' DD_ADDITIONAL_ENDPOINTS='%s'\n" \
      "${LOGS_ENDPOINTS}" "${METRICS_ENDPOINTS}"
    ;;
  --yaml|yaml)
    cat <<EOF
# Drop into /etc/datadog-agent/datadog.yaml (non-blocking shadow dual-ship)
# Note: "is_reliable":false guarantees zero production backpressure.
logs_config:
  additional_endpoints:
    - api_key: "${SHADOW_API_KEY}"
      host: "${SHADOW_VPC_HOST}"
      port: ${SHADOW_LOGS_PORT}
      use_ssl: false
      is_reliable: false
additional_endpoints:
  "http://${SHADOW_VPC_HOST}:${SHADOW_METRICS_PORT}":
    - "${SHADOW_API_KEY}"
EOF
    ;;
  *)
    printf "Usage: %s [SHADOW_VPC_HOST] [--oneline|--yaml]\n" "$0" >&2
    exit 2
    ;;
esac
