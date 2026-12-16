#!/usr/bin/env bash
# Original Bash version: prints days left until the certificate of $1 expires.
# Kept for comparison with cert_expiry.py, which adds multiple hosts,
# thresholds, exit codes, JSON output and handling of invalid certificates.
set -euo pipefail

HOST="${1:?usage: cert_expiry.sh <host> [port]}"
PORT="${2:-443}"

END=$(echo | openssl s_client -connect "$HOST:$PORT" -servername "$HOST" 2>/dev/null \
      | openssl x509 -noout -enddate | cut -d= -f2)
echo $(( ( $(date -d "$END" +%s) - $(date +%s) ) / 86400 ))
