#!/usr/bin/env bash
# Ghost Paper Host Firewall Configuration Template (UFW + nftables reference)
# NOTE: Review interface names and CIDR ranges before applying on production hosts.
set -euo pipefail

# --- Edge / API Gateway Node ---
# Allow only HTTPS (443), HTTP->HTTPS redirect (80), and restricted SSH from admin bastion.
configure_edge_firewall() {
  ufw --force reset
  ufw default deny incoming
  ufw default allow outgoing

  # Allow Cloudflare / public HTTPS & HTTP redirect
  ufw allow 443/tcp comment 'GhostPaper TLS 1.3 Gateway'
  ufw allow 80/tcp comment 'GhostPaper HTTP to HTTPS Redirect'

  # Restrict SSH to management bastion CIDR only (replace with real bastion IP)
  ufw allow from "${ADMIN_BASTION_CIDR:-10.10.0.0/24}" to any port 22 proto tcp comment 'Bastion SSH'

  # Explicitly block direct external access to backend, Redis, PostgreSQL, and KMS ports
  ufw deny 8000/tcp comment 'Block direct FastAPI access'
  ufw deny 5432/tcp comment 'Block direct PostgreSQL access'
  ufw deny 6379/tcp comment 'Block direct Redis access'
  ufw deny 8443/tcp comment 'Block direct KMS access'

  ufw --force enable
}

# --- Internal Database / KMS Node ---
# Zero public ingress; allow only internal app_net/data_net subnet on PostgreSQL/KMS port.
configure_internal_data_firewall() {
  ufw --force reset
  ufw default deny incoming
  ufw default deny outgoing

  ufw allow from "${APP_SUBNET_CIDR:-172.20.0.0/24}" to any port 5432 proto tcp comment 'App to Postgres'
  ufw allow from "${ADMIN_BASTION_CIDR:-10.10.0.0/24}" to any port 22 proto tcp comment 'Bastion SSH'

  ufw --force enable
}

echo "Firewall template loaded. Invoke configure_edge_firewall or configure_internal_data_firewall explicitly."
