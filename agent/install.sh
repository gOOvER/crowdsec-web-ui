#!/usr/bin/env bash
set -euo pipefail

# crowdsec-node-agent installer for Debian / Proxmox / Ubuntu / LXC
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/gOOvER/crowdsec-web-ui/main/agent/install.sh | sudo bash
# Optional env overrides:
#   AGENT_PORT=8095
#   ALLOWED_IP=135.125.155.72
#   AGENT_REPO=gOOvER/crowdsec-web-ui
#   AGENT_VERSION=latest
#   ENROLL_URL=https://crowdsec.example.com
#   ENROLL_TOKEN=<short-lived-token-from-web-ui>
#   AGENT_PUBLIC_IP=<override-ip-for-agent-url>

AGENT_PORT="${AGENT_PORT:-8095}"
ALLOWED_IP="${ALLOWED_IP:-135.125.155.72}"
AGENT_REPO="${AGENT_REPO:-gOOvER/crowdsec-web-ui}"
AGENT_VERSION="${AGENT_VERSION:-agent-latest}"
ENROLL_URL="${ENROLL_URL:-}"
ENROLL_TOKEN="${ENROLL_TOKEN:-}"
AGENT_PUBLIC_IP="${AGENT_PUBLIC_IP:-}"
BIN_PATH="/usr/local/bin/crowdsec-node-agent"
ENV_PATH="/etc/crowdsec-node-agent.env"
SERVICE_PATH="/etc/systemd/system/crowdsec-node-agent.service"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Error: please run as root (sudo)." >&2
  exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

if [[ "$AGENT_VERSION" == "latest" ]]; then
  AGENT_VERSION="agent-latest"
fi
DOWNLOAD_URL="https://github.com/${AGENT_REPO}/releases/download/${AGENT_VERSION}/crowdsec-node-agent-linux-${GOARCH}"

echo "==> Downloading crowdsec-node-agent (${GOARCH}) from ${DOWNLOAD_URL}"
curl -fsSL "$DOWNLOAD_URL" -o "${BIN_PATH}.tmp"
chmod 0755 "${BIN_PATH}.tmp"
mv "${BIN_PATH}.tmp" "${BIN_PATH}"

if [[ -f "$ENV_PATH" ]]; then
  echo "==> Updating existing ${ENV_PATH} (preserving token & existing ALLOWED_IPs)"
  # shellcheck disable=SC1090
  source "$ENV_PATH"
  AGENT_TOKEN="${AGENT_TOKEN:-}"

  # Keep actual listening port from AGENT_LISTEN (e.g. 0.0.0.0:8096 -> 8096)
  if [[ -n "${AGENT_LISTEN:-}" && "${AGENT_LISTEN}" == *:* ]]; then
    EXISTING_PORT="${AGENT_LISTEN##*:}"
    if [[ "$EXISTING_PORT" =~ ^[0-9]+$ ]]; then
      AGENT_PORT="$EXISTING_PORT"
    fi
  fi

  # Merge any new ALLOWED_IP entries into existing AGENT_ALLOWED_IPS (deduplicated)
  MERGED_IPS="${AGENT_ALLOWED_IPS:-127.0.0.1,172.17.0.1}"
  if [[ -n "${ALLOWED_IP:-}" ]]; then
    IFS=',' read -ra NEW_IPS_ARR <<< "${ALLOWED_IP}"
    for nip in "${NEW_IPS_ARR[@]}"; do
      nip="$(echo "$nip" | xargs)"
      if [[ -n "$nip" && ",${MERGED_IPS}," != *",${nip},"* ]]; then
        MERGED_IPS="${MERGED_IPS:+${MERGED_IPS},}${nip}"
      fi
    done
    if grep -q '^AGENT_ALLOWED_IPS=' "$ENV_PATH"; then
      sed -i "s|^AGENT_ALLOWED_IPS=.*|AGENT_ALLOWED_IPS=${MERGED_IPS}|" "$ENV_PATH"
    else
      echo "AGENT_ALLOWED_IPS=${MERGED_IPS}" >> "$ENV_PATH"
    fi
    AGENT_ALLOWED_IPS="$MERGED_IPS"
  fi
else
  AGENT_TOKEN="$(openssl rand -hex 24)"
  ALLOWED_IPS_LIST="127.0.0.1,172.17.0.1"
  if [[ -n "$ALLOWED_IP" ]]; then
    ALLOWED_IPS_LIST="${ALLOWED_IPS_LIST},${ALLOWED_IP}"
  fi
  AUTOUPDATE_ENABLED="true"
  if [[ "$AGENT_VERSION" != "agent-latest" ]]; then
    AUTOUPDATE_ENABLED="false"
  fi
  cat > "$ENV_PATH" <<EOF
AGENT_LISTEN=0.0.0.0:${AGENT_PORT}
AGENT_TOKEN=${AGENT_TOKEN}
AGENT_ALLOWED_IPS=${ALLOWED_IPS_LIST}
AGENT_UPDATE_REPO=${AGENT_REPO}
AGENT_UPDATE_TAG=${AGENT_VERSION}
AGENT_AUTOUPDATE=${AUTOUPDATE_ENABLED}
CROWDSEC_CONFIG_DIR=/etc/crowdsec
CROWDSEC_SNAPSHOT_DIR=/var/lib/crowdsec-node-agent/snapshots
EOF
  chmod 0600 "$ENV_PATH"
fi

mkdir -p /var/lib/crowdsec-node-agent/snapshots
chmod 0700 /var/lib/crowdsec-node-agent /var/lib/crowdsec-node-agent/snapshots

cat > "$SERVICE_PATH" <<EOF
[Unit]
Description=CrowdSec Node Agent (gOOvER/crowdsec-web-ui)
After=network-online.target crowdsec.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=${ENV_PATH}
ExecStart=${BIN_PATH}
Restart=always
RestartSec=3
NoNewPrivileges=true
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable crowdsec-node-agent.service
systemctl restart crowdsec-node-agent.service

if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  IFS=',' read -ra ALLOWED_IPS_ARR <<< "${ALLOWED_IP}"
  for ip in "${ALLOWED_IPS_ARR[@]}"; do
    ip="$(echo "$ip" | xargs)"
    if [[ -n "$ip" ]]; then
      echo "==> Adding UFW rule: allow ${ip} -> ${AGENT_PORT}/tcp"
      ufw allow from "${ip}" to any port "${AGENT_PORT}" proto tcp comment "crowdsec-node-agent" >/dev/null || true
    fi
  done
fi

echo ""
echo "=================================================================="
echo " crowdsec-node-agent installed and running!"
echo "=================================================================="
echo " Listen:     0.0.0.0:${AGENT_PORT}"
echo " Allowed IP: ${ALLOWED_IP}"
echo " Token:      ${AGENT_TOKEN}"
echo " Status:     systemctl status crowdsec-node-agent"
echo "=================================================================="

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/ }"
  s="${s//$'\r'/ }"
  printf '%s' "$s"
}

if [[ -n "$ENROLL_URL" && -n "$ENROLL_TOKEN" ]]; then
  NODE_HOSTNAME="$(hostname -f 2>/dev/null || hostname)"
  NODE_IP="$AGENT_PUBLIC_IP"
  if [[ -z "$NODE_IP" ]]; then
    NODE_IP="$(curl -fsS --max-time 4 https://api.ipify.org 2>/dev/null || true)"
  fi
  if [[ -z "$NODE_IP" ]]; then
    NODE_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  fi
  AGENT_URL="http://${NODE_IP:-127.0.0.1}:${AGENT_PORT}"
  CS_VERSION="$(crowdsec -version 2>&1 | grep -m1 'version:' | awk '{print $2}' || true)"
  NODE_OS="$(uname -s 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)"

  PAYLOAD=$(printf '{"hostname":"%s","agentUrl":"%s","agentToken":"%s","remoteIp":"%s","os":"%s","arch":"%s","crowdsecVersion":"%s","agentVersion":"%s"}' \
    "$(json_escape "$NODE_HOSTNAME")" \
    "$(json_escape "$AGENT_URL")" \
    "$(json_escape "$AGENT_TOKEN")" \
    "$(json_escape "$NODE_IP")" \
    "$(json_escape "$NODE_OS")" \
    "$(json_escape "$GOARCH")" \
    "$(json_escape "$CS_VERSION")" \
    "$(json_escape "$AGENT_VERSION")")

  echo ""
  echo "==> Submitting enrollment request to ${ENROLL_URL%/}/api/agents/enroll ..."
  if curl -fsS --max-time 15 -X POST \
    -H "Authorization: Bearer ${ENROLL_TOKEN}" \
    -H "Content-Type: application/json" \
    -d "$PAYLOAD" \
    "${ENROLL_URL%/}/api/agents/enroll" >/dev/null; then
    echo "==> Enrollment request submitted! Please approve '${NODE_HOSTNAME}' in CrowdSec Web UI (Nodes & Rules)."
  else
    echo "Warning: Auto-enrollment request failed (check ENROLL_URL / ENROLL_TOKEN). You can still add this node manually using the token above." >&2
  fi
fi
