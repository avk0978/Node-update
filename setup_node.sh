#!/bin/bash
# Nevod Node — Automated Setup
# Run as root on a fresh Ubuntu 20.04 / 22.04 / 24.04 server
# Usage: bash setup_node.sh [EMAIL_FOR_SSL]
#
# Installs: Docker, coturn (TURN server), nginx (HTTPS/SSL), Nevod node
# All traffic stays within the Nevod node — no third-party services.

set -euo pipefail

EMAIL="${1:-}"
NEVOD_DIR="${NEVOD_DIR:-/root/Nevod}"
# https (not git@) so a fresh box with no SSH deploy key can still clone —
# this repo is public, no auth needed to read it.
NEVOD_REPO_URL="${NEVOD_REPO_URL:-https://github.com/avk0978/Node-update.git}"
# Optional: a second git remote (e.g. mirrored on your own infrastructure)
# update_checker.py falls back to if github.com itself becomes unreachable.
# Only the SIGNATURE (see update_checker.py's own doc comment) is trusted —
# adding a mirror doesn't weaken that, it's just an alternate transport.
UPDATE_MIRROR_REMOTE="${UPDATE_MIRROR_REMOTE:-}"

# ── detect public IP ───────────────────────────────────────────────────────
IP=$(curl -sf https://api.ipify.org || curl -sf https://ifconfig.me || hostname -I | awk '{print $1}')
DOMAIN="${IP//./-}.sslip.io"

echo ""
echo "╔══════════════════════════════════════════╗"
echo "║          Nevod Node Setup                ║"
echo "╚══════════════════════════════════════════╝"
echo "  Server IP   : $IP"
echo "  Domain      : $DOMAIN"
echo "  Nevod dir   : $NEVOD_DIR"
echo ""

# ── install packages ───────────────────────────────────────────────────────
echo ""
echo "→ installing packages…"
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y \
    ca-certificates curl gnupg lsb-release git \
    nginx python3-certbot-nginx \
    coturn \
    ufw

# ── clone or reuse Nevod files ────────────────────────────────────────────
# Previously this required files to already be scp'd in place — but a plain
# copy has no git history for update_checker.py to `git fetch`/`checkout`
# against. A real clone is what makes auto-update possible at all.
if [[ ! -d "$NEVOD_DIR" ]]; then
    echo "→ $NEVOD_DIR not found — cloning $NEVOD_REPO_URL"
    git clone "$NEVOD_REPO_URL" "$NEVOD_DIR"
elif [[ ! -d "$NEVOD_DIR/.git" ]]; then
    echo "  ⚠ $NEVOD_DIR exists but isn't a git clone (likely deployed via scp) —"
    echo "    auto-update (update_checker.py) needs a real git checkout to work."
    echo "    One-time migration: cd $NEVOD_DIR && git init && git remote add origin $NEVOD_REPO_URL"
    echo "    && git fetch && git checkout -f master  (data/ and .env are already .gitignore'd,"
    echo "    this won't touch them). Continuing setup without auto-update for now."
fi

if [[ -n "$UPDATE_MIRROR_REMOTE" && -d "$NEVOD_DIR/.git" ]]; then
    (cd "$NEVOD_DIR" && git remote remove mirror 2>/dev/null; git remote add mirror "$UPDATE_MIRROR_REMOTE")
    echo "  ✓ configured 'mirror' git remote → $UPDATE_MIRROR_REMOTE"
fi

# ── generate secrets ───────────────────────────────────────────────────────
ENV_FILE="$NEVOD_DIR/.env"
if [[ -f "$ENV_FILE" ]]; then
    echo "→ .env already exists, keeping existing secrets"
    source "$ENV_FILE"
else
    TURN_SECRET=$(openssl rand -hex 32)
    ADMIN_PASS=$(openssl rand -hex 16)
    cat > "$ENV_FILE" << EOF
TURN_SECRET=$TURN_SECRET
NEVOD_ADMIN_PASSWORD=$ADMIN_PASS
EOF
    echo "→ generated secrets → $ENV_FILE"
fi

TURN_SECRET="${TURN_SECRET:-}"
[[ -z "$TURN_SECRET" ]] && { grep -oP 'TURN_SECRET=\K.*' "$ENV_FILE" > /tmp/ts; TURN_SECRET=$(cat /tmp/ts); }

# ── Docker ─────────────────────────────────────────────────────────────────
if ! command -v docker &>/dev/null; then
    echo "→ installing Docker…"
    curl -fsSL https://get.docker.com | sh
fi
if ! docker compose version &>/dev/null 2>&1; then
    apt-get install -y docker-compose-plugin
fi
systemctl enable docker --now

# ── firewall ───────────────────────────────────────────────────────────────
echo "→ configuring firewall…"
ufw allow 22/tcp    comment 'SSH'
ufw allow 80/tcp    comment 'HTTP (Let'\''s Encrypt)'
ufw allow 443/tcp   comment 'HTTPS (PWA)'
ufw allow 8765/tcp  comment 'Nevod WebSocket'
ufw allow 8766/tcp  comment 'Nevod admin'
ufw allow 3478/tcp  comment 'TURN (TCP)'
ufw allow 3478/udp  comment 'TURN (UDP)'
ufw allow 49152:65535/udp comment 'TURN relay ports'

# On a shared server (other containers already running) with ufw currently
# inactive, force-enabling here could unexpectedly cut off ports other
# services rely on that were never explicitly allowed. Only auto-enable on
# what looks like a fresh, single-purpose box.
if command -v docker &>/dev/null && [[ -n "$(docker ps -q 2>/dev/null)" ]] \
   && ufw status 2>/dev/null | head -1 | grep -q inactive; then
    echo "  ⚠ other containers already running and ufw is inactive — this looks like a"
    echo "    shared server. Skipping 'ufw enable' so we don't firewall off ports other"
    echo "    services depend on. Review 'ufw status' and the rules above, then run"
    echo "    'ufw enable' yourself once you've confirmed nothing else breaks."
else
    ufw --force enable
fi

# ── coturn ─────────────────────────────────────────────────────────────────
echo "→ configuring coturn…"
mkdir -p /var/log/coturn

cat > /etc/turnserver.conf << COTURN
# Nevod TURN server — auto-generated by setup_node.sh
listening-port=3478
listening-ip=0.0.0.0
relay-ip=$IP
external-ip=$IP
realm=nevod
server-name=nevod

# HMAC-based time-limited credentials (no static passwords)
use-auth-secret
static-auth-secret=$TURN_SECRET

# Relay only to RFC1918 and public addresses (block localhost)
no-loopback-peers
no-multicast-peers

# Limits
total-quota=200
max-bps=4000000
user-quota=10

# Logging
log-file=/var/log/coturn/turn.log
simple-log

# No TLS on TURN port (media encrypted by WebRTC DTLS/SRTP)
no-tls
no-dtls
fingerprint
COTURN

# Enable coturn service (Ubuntu requires this flag)
echo "TURNSERVER_ENABLED=1" > /etc/default/coturn

systemctl enable coturn
systemctl restart coturn
echo "  ✓ coturn running on $IP:3478"

# ── nginx + SSL ────────────────────────────────────────────────────────────
echo "→ configuring nginx…"

# Shared servers may already have something bound to 80/443 (another site's
# reverse-proxy container, e.g.). A standalone nginx can't bind there — and
# under `set -e` that failure would abort this whole script, including the
# docker compose step below that actually starts the Nevod node. Detect the
# conflict up front and skip nginx/SSL instead: the node itself (messaging,
# calls, TURN) does not depend on nginx — only the browser PWA and admin
# panel do.
PORTS_BUSY=false
if ss -Htln 2>/dev/null | grep -qE ':80[[:space:]]|:443[[:space:]]'; then
    PORTS_BUSY=true
fi

if [[ "$PORTS_BUSY" == true ]]; then
    systemctl disable --now nginx 2>/dev/null || true
    echo "  ⚠ ports 80/443 already in use by another process — skipping nginx/SSL setup"
    echo "    (the Nevod node itself needs none of this — messaging/calls/TURN work regardless)"
    echo "    To serve the PWA + admin panel, integrate manually into whatever already owns"
    echo "    80/443: mount $NEVOD_DIR/nginx-nevod-vhost-http.conf into its conf.d, put it on"
    echo "    the same docker network as nevod_node, and point its ACME webroot at that proxy's"
    echo "    existing certbot webroot path."
else
    cp "$NEVOD_DIR/nginx-nevod.conf" /etc/nginx/sites-available/nevod

    # Patch domain and root path in nginx config
    sed -i "s|server_name .*;|server_name $DOMAIN;|g"          /etc/nginx/sites-available/nevod
    sed -i "s|root /root/Nevod/pwa;|root $NEVOD_DIR/pwa;|g"    /etc/nginx/sites-available/nevod

    ln -sf /etc/nginx/sites-available/nevod /etc/nginx/sites-enabled/nevod
    rm -f /etc/nginx/sites-enabled/default

    nginx -t && systemctl enable nginx && systemctl reload nginx

    echo "→ obtaining SSL certificate for $DOMAIN…"
    if [[ -n "$EMAIL" ]]; then
        CERTBOT_ARGS="--email $EMAIL --agree-tos --no-eff-email"
    else
        CERTBOT_ARGS="--register-unsafely-without-email --agree-tos"
    fi
    certbot --nginx -d "$DOMAIN" $CERTBOT_ARGS --non-interactive || true

    # Auto-renew
    (crontab -l 2>/dev/null | grep -v certbot; \
     echo "0 3 * * * certbot renew --quiet && systemctl reload nginx") | crontab -
fi

# ── docker-compose env ─────────────────────────────────────────────────────
# Patch NEVOD_ADDRESS in docker-compose to use detected IP
COMPOSE_FILE="$NEVOD_DIR/docker-compose.nevod.yml"
sed -i "s|NEVOD_ADDRESS=.*|NEVOD_ADDRESS=$IP:8765|g" "$COMPOSE_FILE"

# ── start Nevod node ───────────────────────────────────────────────────────
echo "→ starting Nevod node…"
cd "$NEVOD_DIR"
docker compose -f docker-compose.nevod.yml --env-file .env up -d --build

# ── auto-update ────────────────────────────────────────────────────────────
# Only meaningful once $NEVOD_DIR is a real git clone (see above) — a plain
# scp'd copy has nothing for `git fetch` to work against, so update_checker.py
# would just fail every run. Installing the cron entry regardless is harmless
# either way (it fails safe — logs and does nothing — until the directory is
# a real clone); skipping it here would silently leave nodes unupdatable.
if [[ -d "$NEVOD_DIR/.git" ]]; then
    (crontab -l 2>/dev/null | grep -v update_checker.py; \
     echo "0 */6 * * * cd $NEVOD_DIR && python3 update_checker.py >> update.log 2>&1") | crontab -
    echo "  ✓ auto-update check installed (every 6h, see $NEVOD_DIR/update.log)"
else
    echo "  ⚠ auto-update NOT installed — $NEVOD_DIR isn't a git clone yet (see migration note above)"
fi

# ── done ───────────────────────────────────────────────────────────────────
echo ""
echo "╔══════════════════════════════════════════╗"
echo "║              ✓ Setup Complete            ║"
echo "╚══════════════════════════════════════════╝"
if [[ "$PORTS_BUSY" == false ]]; then
    echo "  PWA            : https://$DOMAIN"
    echo "  Admin panel    : https://$DOMAIN/nevod-admin"
else
    echo "  PWA / Admin    : not exposed — ports 80/443 busy, see warning above"
fi
echo "  WebSocket      : wss://$DOMAIN/nevod-ws  (or $IP:8765)"
echo "  TURN server    : turn:$IP:3478"
echo ""
echo "  Secrets stored : $ENV_FILE  (keep this file safe!)"
echo ""
echo "  First run — check node_id and TLS fingerprint:"
echo "    docker logs nevod_node 2>&1 | head -20"
echo ""
