#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run with sudo: sudo bash $0"
  exit 1
fi

# 1. Create and enable 2 GB swap (using dd so it works cleanly on both ext4 and XFS)
if ! swapon --show | grep -q '/swapfile'; then
  echo "[1/5] Creating 2 GB /swapfile..."
  dd if=/dev/zero of=/swapfile bs=1M count=2048 status=progress
  chmod 600 /swapfile
  mkswap /swapfile
  swapon /swapfile
else
  echo "[1/5] /swapfile is already active."
fi

if ! grep -q '^/swapfile ' /etc/fstab; then
  echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

# Keep hot data in RAM and only swap under real pressure
cat <<'EOF' > /etc/sysctl.d/99-cul-swap.conf
vm.swappiness=10
vm.vfs_cache_pressure=50
EOF
sysctl --system >/dev/null

# 2. Install Git, Docker Engine, and Docker Compose v2 plugin
echo "[2/5] Installing Git, Docker, and Docker Compose..."
. /etc/os-release

case "${ID}" in
  ubuntu|debian)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y ca-certificates curl git

    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL "https://download.docker.com/linux/${ID}/gpg" -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc

    ARCH="$(dpkg --print-architecture)"
    echo "deb [arch=${ARCH} signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/${ID} ${VERSION_CODENAME} stable" \
      > /etc/apt/sources.list.d/docker.list

    apt-get update
    apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    ;;
  amzn)
    dnf update -y
    dnf install -y docker git

    ARCH="$(uname -m)"
    mkdir -p /usr/local/lib/docker/cli-plugins
    curl -fsSL "https://github.com/docker/compose/releases/latest/download/docker-compose-linux-${ARCH}" \
      -o /usr/local/lib/docker/cli-plugins/docker-compose
    chmod +x /usr/local/lib/docker/cli-plugins/docker-compose
    ;;
  *)
    echo "Unsupported OS ID '${ID}'. Supported: ubuntu, debian, amzn."
    exit 1
    ;;
esac

# 3. Configure Docker log rotation
echo "[3/5] Configuring Docker log rotation..."
mkdir -p /etc/docker
if [[ ! -f /etc/docker/daemon.json ]]; then
  cat <<'EOF' > /etc/docker/daemon.json
{
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  }
}
EOF
else
  echo "Note: /etc/docker/daemon.json already exists; leaving it untouched."
fi

# 4. Cap systemd journal logs to 100 MB
echo "[4/5] Capping systemd journal size..."
mkdir -p /etc/systemd/journald.conf.d
cat <<'EOF' > /etc/systemd/journald.conf.d/99-cap.conf
[Journal]
SystemMaxUse=100M
EOF
systemctl restart systemd-journald

# 5. Enable Docker on boot and grant non-root user docker access
echo "[5/5] Enabling Docker service..."
systemctl enable --now docker

TARGET_USER="${SUDO_USER:-}"
if [[ -n "${TARGET_USER}" && "${TARGET_USER}" != "root" ]]; then
  usermod -aG docker "${TARGET_USER}"
  echo "Added ${TARGET_USER} to docker group (log out and back in for it to take effect)."
fi

echo
echo "=== Done ==="
free -h
df -h /
docker --version
docker compose version
