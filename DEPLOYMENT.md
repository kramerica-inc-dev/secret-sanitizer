# Secret Sanitizer — Deployment Guide

Complete installation instructions for deploying Secret Sanitizer on a Proxmox LXC container.

## Prerequisites

- Proxmox VE host with access to create LXC containers
- Debian 12 LXC template (`debian-12-standard_12.7-1_amd64.tar.zst`)
- Reverse proxy with SSL (e.g., NPMplus, Nginx Proxy Manager)
- Optional: Authelia or similar for 2FA authentication

---

## 1. Create LXC container

```bash
pct create <VMID> local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst \
  --hostname secret-sanitizer \
  --memory 2048 \
  --swap 1024 \
  --cores 2 \
  --rootfs local-lvm:8 \
  --net0 name=eth0,bridge=vmbr0,ip=dhcp \
  --unprivileged 1 \
  --features nesting=1 \
  --start 1
```

> **Resource requirements:** 1GB RAM + 1GB swap minimum (spaCy + Deduce need ~1.7GB at peak). 8GB disk for Python packages + spaCy model. Scale down to 256MB RAM / 4GB disk if only using Betterleaks (Quick mode).

## 2. Install Node.js 20

```bash
pct exec <VMID> -- bash -c "apt update && apt install -y curl ca-certificates && \
  curl -fsSL https://deb.nodesource.com/setup_20.x | bash - && apt install -y nodejs"
```

## 3. Install Betterleaks

```bash
pct exec <VMID> -- bash -c "
  curl -sSL https://github.com/betterleaks/betterleaks/releases/download/v1.6.1/betterleaks_1.6.1_linux_x64.tar.gz \
    | tar xz -C /usr/local/bin betterleaks && \
  chmod +x /usr/local/bin/betterleaks && \
  betterleaks version
"
```

> Betterleaks is the actively-maintained successor to Gitleaks (same author, MIT-licensed). The existing `.gitleaks.toml` config is read natively — no rename required.

## 4. Install PDF extraction tools

```bash
pct exec <VMID> -- apt install -y poppler-utils
pct exec <VMID> -- pdftotext -v
```

## 5. Install Python 3 + PII service

```bash
pct exec <VMID> -- apt install -y python3 python3-pip python3-venv
```

Create virtual environment and install dependencies:

```bash
pct exec <VMID> -- bash -c "
  cd /opt/secret-sanitizer && \
  python3 -m venv pii-venv && \
  pii-venv/bin/pip install flask presidio-analyzer presidio-anonymizer deduce && \
  pii-venv/bin/python -m spacy download nl_core_news_lg
"
```

> **Note:** spaCy model download is ~500MB. Total venv size is ~1.5GB.

Build Deduce lookup structures (first-time initialization):

```bash
pct exec <VMID> -- bash -c "
  /opt/secret-sanitizer/pii-venv/bin/python -c \"
from deduce import Deduce
print('Building Deduce lookup structures...')
d = Deduce(build_lookup_structs=True)
print('Done')
\"
"
```

> **Note:** This takes 1-2 minutes and only runs once. The structures are cached for subsequent starts.

## 6. Deploy application files

Create the application directory:

```bash
pct exec <VMID> -- mkdir -p /opt/secret-sanitizer/public
```

Copy the application files to the container. From your local machine, transfer to the Proxmox host first, then push into the container:

```bash
# From your local machine → Proxmox host
scp server.js devices.js devices-cli.js package.json pii_service.py .gitleaks.toml root@<PROXMOX_IP>:/tmp/
scp public/index.html root@<PROXMOX_IP>:/tmp/index.html

# From Proxmox host → container
pct push <VMID> /tmp/server.js /opt/secret-sanitizer/server.js
pct push <VMID> /tmp/devices.js /opt/secret-sanitizer/devices.js
pct push <VMID> /tmp/devices-cli.js /opt/secret-sanitizer/devices-cli.js
pct push <VMID> /tmp/pii_service.py /opt/secret-sanitizer/pii_service.py
pct push <VMID> /tmp/index.html /opt/secret-sanitizer/public/index.html
pct push <VMID> /tmp/.gitleaks.toml /opt/secret-sanitizer/.gitleaks.toml
pct push <VMID> /tmp/package.json /opt/secret-sanitizer/package.json
```

Install Node.js dependencies:

```bash
pct exec <VMID> -- bash -c "cd /opt/secret-sanitizer && npm install --production"
```

## 7. Infrastructure hardening

### Temp file auto-cleanup (systemd-tmpfiles)

```bash
pct exec <VMID> -- bash -c 'cat > /etc/tmpfiles.d/secret-sanitizer.conf << EOF
# Auto-cleanup temp files older than 5 minutes
e /tmp/sanitize-* - - - 5m
e /tmp/upload_* - - - 5m
EOF'
pct exec <VMID> -- systemd-tmpfiles --create
```

### Disable core dumps

```bash
pct exec <VMID> -- bash -c '
  echo "kernel.core_pattern=/dev/null" >> /etc/sysctl.d/99-no-coredump.conf
  sysctl -p /etc/sysctl.d/99-no-coredump.conf
  mkdir -p /etc/systemd/coredump.conf.d
  cat > /etc/systemd/coredump.conf.d/disable.conf << EOF
[Coredump]
Storage=none
ProcessSizeMax=0
EOF
'
```

### Limit log retention

```bash
pct exec <VMID> -- bash -c '
  mkdir -p /etc/systemd/journald.conf.d
  cat > /etc/systemd/journald.conf.d/retention.conf << EOF
[Journal]
MaxRetentionSec=48h
SystemMaxUse=50M
EOF
  systemctl restart systemd-journald
'
```

## 8. Create systemd services

### Node.js service (main API)

```bash
pct exec <VMID> -- bash -c 'cat > /etc/systemd/system/secret-sanitizer.service << EOF
[Unit]
Description=Secret Sanitizer
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/secret-sanitizer
ExecStart=/usr/bin/node server.js
Restart=on-failure
RestartSec=5
Environment=NODE_ENV=production
Environment=PORT=3100
# Device pairing (see section 11). Empty = pairing inactive, nothing gated.
Environment=SANITIZER_TRUSTED_PROXIES=<PROXY_IP>
Environment=SANITIZER_DEVICES_DB=/opt/secret-sanitizer/data/devices.sqlite
Environment=SANITIZER_ALLOWED_ORIGINS=https://secret.yourdomain.com

[Install]
WantedBy=multi-user.target
EOF'
```

### Python PII service

```bash
pct exec <VMID> -- bash -c 'cat > /etc/systemd/system/pii-service.service << EOF
[Unit]
Description=PII Detection Service (Presidio + Deduce)
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/secret-sanitizer
ExecStart=/opt/secret-sanitizer/pii-venv/bin/python pii_service.py
Restart=on-failure
RestartSec=10
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=multi-user.target
EOF'
```

### Enable and start both services

```bash
pct exec <VMID> -- bash -c "
  systemctl daemon-reload && \
  systemctl enable --now pii-service && \
  sleep 15 && \
  systemctl enable --now secret-sanitizer
"
```

> **Note:** Start pii-service first and wait ~15 seconds for Presidio + Deduce to initialize before starting the Node.js service.

## 9. Verify

```bash
# Service status
pct exec <VMID> -- systemctl status secret-sanitizer --no-pager | head -6
pct exec <VMID> -- systemctl status pii-service --no-pager | head -6

# Health check
pct exec <VMID> -- curl -s http://localhost:3100/health | python3 -m json.tool

# Functional test (deep scan)
pct exec <VMID> -- curl -s -X POST http://localhost:3100/api/sanitize \
  -H "Content-Type: application/json" \
  -d '{"text":"Jan de Vries zijn IBAN is NL91ABNA0417164300 en token=abc123def456ghi789jkl","depth":"deep"}'
```

## 10. Reverse proxy setup

Configure your reverse proxy to forward traffic to `http://<CONTAINER_IP>:3100`:

- SSL termination at the proxy
- WebSocket support not required
- Set `client_max_body_size 50m;` for file uploads
- Optional: Add Authelia for 2FA authentication

Example for NPMplus/Nginx Proxy Manager:
- Domain: `secret.yourdomain.com`
- Scheme: `http`
- Forward hostname/IP: `<CONTAINER_IP>`
- Forward port: `3100`
- SSL: Force, HTTP/2 support

## 11. Device pairing (optional)

Instead of keeping the whole host behind the auth gateway, the gateway protects only
`/koppel`. A browser logs in there once and receives a long-lived device cookie; after that
the app checks the cookie itself and the rest of the host can bypass the gateway.

**Scope.** The check applies only to requests whose TCP source is listed in
`SANITIZER_TRUSTED_PROXIES`. Direct calls on the internal address (for example an ingest
pipeline calling `http://<CONTAINER_IP>:3100/api/sanitize`) are not gated and behave exactly
as before. Do not list the address of such a machine client, or of a forwarder it uses, as a
trusted proxy.

| variable | default | meaning |
|---|---|---|
| `SANITIZER_TRUSTED_PROXIES` | empty | comma-separated reverse-proxy addresses. Only from these are `Remote-User` and `X-Forwarded-For` believed, and only their requests need a device cookie. Empty: pairing inactive. |
| `SANITIZER_DEVICES_DB` | `./data/devices.sqlite` | SQLite file with paired devices (SHA-256 of the token, name, user agent, user, timestamps). No scan content. |
| `SANITIZER_ALLOWED_ORIGINS` | empty | extra origins allowed on write requests, for a proxy location that does not pass the original `Host`. |
| `SANITIZER_COOKIE_SECURE` | `1` | `0` drops the `Secure` attribute (local testing over plain HTTP only). |
| `PORT`, `HOST` | `3100`, `0.0.0.0` | listen address. |

**Behaviour via the proxy.** Cookie `ss_device`: HttpOnly, Secure, SameSite=Lax, 400 days,
re-issued after a day of use, expires after 180 days unused. Without a valid cookie `/api/*`
returns 401 and pages redirect (303) to `/niet-gekoppeld`. Always public: `/health`,
`/koppel`, `/niet-gekoppeld`. A write request with a foreign `Origin` returns 403 (on every
address). `/koppel` accepts `Remote-User` only from a trusted proxy; the proxy must set that
header itself (overwriting anything the client sent).

**Gateway rules (Authelia example).** Above any wildcard rule, `/koppel` first:

```yaml
    - domain: 'secret.yourdomain.com'
      resources:
        - '^/koppel([/?].*)?$'
      policy: two_factor
    - domain: 'secret.yourdomain.com'
      policy: bypass
```

If the proxy host has separate locations with their own `auth_request` (for example
`location /api/`), they all follow the same rules; only the location that serves `/koppel`
needs to forward `Remote-User`. Switch the bypass on only after your devices are paired.

**Managing devices** (as the service user):

```bash
cd /opt/secret-sanitizer
SANITIZER_DEVICES_DB=/opt/secret-sanitizer/data/devices.sqlite node devices-cli.js list
SANITIZER_DEVICES_DB=/opt/secret-sanitizer/data/devices.sqlite node devices-cli.js revoke <id>
SANITIZER_DEVICES_DB=/opt/secret-sanitizer/data/devices.sqlite node devices-cli.js expire
```

---

## Updating

### Application files

```bash
# Backup current files
pct exec <VMID> -- cp /opt/secret-sanitizer/server.js /opt/secret-sanitizer/server.js.bak
pct exec <VMID> -- cp /opt/secret-sanitizer/public/index.html /opt/secret-sanitizer/public/index.html.bak

# Deploy new files (from local machine via Proxmox host)
scp server.js root@<PROXMOX_IP>:/tmp/server.js
pct push <VMID> /tmp/server.js /opt/secret-sanitizer/server.js
pct exec <VMID> -- systemctl restart secret-sanitizer
```

### Python PII service

```bash
pct exec <VMID> -- cp /opt/secret-sanitizer/pii_service.py /opt/secret-sanitizer/pii_service.py.bak
scp pii_service.py root@<PROXMOX_IP>:/tmp/pii_service.py
pct push <VMID> /tmp/pii_service.py /opt/secret-sanitizer/pii_service.py
pct exec <VMID> -- systemctl restart pii-service
```

---

## Troubleshooting

### PII service crashes on startup

**Symptom:** `pii-service` fails with `EOFError: Ran out of input`
**Cause:** Corrupt Deduce cache (often after OOM kill during initial setup)
**Fix:**
```bash
pct exec <VMID> -- systemctl stop pii-service
pct exec <VMID> -- bash -c "find / -path '*/deduce*cache*' -exec rm -rf {} + 2>/dev/null; rm -rf /root/.cache/deduce"
pct exec <VMID> -- bash -c "/opt/secret-sanitizer/pii-venv/bin/python -c \"from deduce import Deduce; Deduce(build_lookup_structs=True)\""
pct exec <VMID> -- systemctl start pii-service
```

### Out of memory

**Symptom:** Services get OOM-killed
**Cause:** Insufficient RAM for spaCy model + Deduce lookups
**Fix:** Ensure at least 2GB RAM + 1GB swap:
```bash
pct set <VMID> --memory 2048 --swap 1024
pct reboot <VMID>
```

### PII service unavailable (Quick mode still works)

**Symptom:** Standard/Deep scans fail, Quick scans work
**Cause:** Python PII service not running
**Fix:**
```bash
pct exec <VMID> -- systemctl status pii-service --no-pager
pct exec <VMID> -- journalctl -u pii-service --no-pager -n 20
pct exec <VMID> -- systemctl restart pii-service
```

### Betterleaks false positives

**Fix:** Edit `/opt/secret-sanitizer/.gitleaks.toml` (filename retained for backwards-compat; Betterleaks reads it natively) to add patterns to the relevant rule's allowlist or the global allowlist:
```toml
[allowlist]
regexes = [
  '''your-false-positive-pattern'''
]
```

Restart after changes: `systemctl restart secret-sanitizer`
