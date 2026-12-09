#!/usr/bin/env bash
#
# One-line installer / updater for the MikroTik CPE Patcher web UI.
#
#   curl -fsSL https://raw.githubusercontent.com/codyvolckmar/mikrotik-patcher/main/install.sh | sudo bash
#   curl -fsSL .../install.sh | sudo bash -s -- --iface eth0
#
set -euo pipefail

REPO_URL="${REPO_URL:-https://github.com/codyvolckmar/mikrotik-patcher.git}"
BRANCH="${BRANCH:-main}"
INSTALL_DIR="${INSTALL_DIR:-/opt/mikrotik-patcher}"
SERVICE_NAME="${SERVICE_NAME:-mikrotik-patcher}"
SERVICE_USER="${SERVICE_USER:-mikrotik-patcher}"
WEB_HOST="${CPE_WEB_HOST:-127.0.0.1}"
WEB_PORT="${CPE_WEB_PORT:-8765}"
WEB_IFACE="${CPE_WEB_IFACE:-}"
START=1
UNINSTALL=0
PURGE=0

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mWARN:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<EOF
Usage: install.sh [options]

Options:
  --iface NAME    bind the web UI to this interface's IPv4 (e.g. eth0)
  --host ADDR     bind address (default 127.0.0.1)
  --port PORT     web UI port (default 8765)
  --dir PATH      install directory (default /opt/mikrotik-patcher)
  --branch NAME   git branch (default main)
  --no-start      install/enable but don't start the service
  --uninstall     stop/disable/remove the service
  --purge         with --uninstall: also delete the install dir and user
  -h, --help      show this help

Examples:
  curl -fsSL https://raw.githubusercontent.com/codyvolckmar/mikrotik-patcher/main/install.sh | sudo bash
  curl -fsSL .../install.sh | sudo bash -s -- --iface eth0
EOF
}

need_arg() { [ "$#" -ge 2 ] || die "$1 needs a value"; }
while [ $# -gt 0 ]; do
    case "$1" in
        --iface)      need_arg "$@"; WEB_IFACE="$2"; shift 2 ;;
        --host)       need_arg "$@"; WEB_HOST="$2"; shift 2 ;;
        --port)       need_arg "$@"; WEB_PORT="$2"; shift 2 ;;
        --dir)        need_arg "$@"; INSTALL_DIR="$2"; shift 2 ;;
        --branch)     need_arg "$@"; BRANCH="$2"; shift 2 ;;
        --no-start)   START=0; shift ;;
        --uninstall)  UNINSTALL=1; shift ;;
        --purge)      PURGE=1; shift ;;
        -h|--help)    usage; exit 0 ;;
        *)            die "unknown option: $1 (try --help)" ;;
    esac
done

[ "$(id -u)" -eq 0 ] || die "run as root: sudo bash install.sh ..."
command -v systemctl >/dev/null 2>&1 || die "systemd is required (systemctl not found)"
case "$WEB_PORT" in
    ''|*[!0-9]*) die "invalid --port: $WEB_PORT" ;;
esac
[ "$WEB_PORT" -ge 1 ] && [ "$WEB_PORT" -le 65535 ] || die "invalid --port: $WEB_PORT"
[ -n "$WEB_HOST" ] || die "--host cannot be empty"

if [ "$PURGE" = 1 ] && [ "$UNINSTALL" = 0 ]; then
    die "--purge only makes sense with --uninstall"
fi

if [ "$UNINSTALL" = 1 ]; then
    log "Stopping and disabling $SERVICE_NAME"
    systemctl disable --now "$SERVICE_NAME" 2>/dev/null || true
    rm -f "/etc/systemd/system/$SERVICE_NAME.service"
    systemctl daemon-reload
    if [ "$PURGE" = 1 ]; then
        log "Removing $INSTALL_DIR"
        rm -rf "$INSTALL_DIR"
        if id -u "$SERVICE_USER" >/dev/null 2>&1; then
            userdel "$SERVICE_USER" 2>/dev/null || true
        fi
        if getent group "$SERVICE_USER" >/dev/null 2>&1; then
            groupdel "$SERVICE_USER" 2>/dev/null || true
        fi
    fi
    log "Uninstalled. $( [ "$PURGE" = 1 ] && echo 'Config, state and user removed.' || echo 'Config/state left in place.' )"
    exit 0
fi

# --- dependencies -----------------------------------------------------------
install_pkgs() {
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y "$@"
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y "$@"
    elif command -v yum >/dev/null 2>&1; then
        yum install -y "$@"
    else
        die "missing prerequisites ($*) and no supported package manager"
    fi
}

need=()
command -v git >/dev/null 2>&1 || need+=(git)
command -v curl >/dev/null 2>&1 || need+=(curl)
command -v python3 >/dev/null 2>&1 || need+=(python3)
if ! python3 -m venv --help >/dev/null 2>&1; then
    need+=(python3-venv)
fi
if [ "${#need[@]}" -gt 0 ]; then
    log "Installing prerequisites: ${need[*]}"
    install_pkgs "${need[@]}"
fi
python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)' \
    || die "Python 3.8 or newer is required"

INSTALL_DIR="$(realpath -m "$INSTALL_DIR")"

# Validate the interface before installing anything that would fail at boot.
if [ -n "$WEB_IFACE" ]; then
    command -v ip >/dev/null 2>&1 || die "the 'ip' command is required for --iface"
    IFACE_IP="$(ip -4 -o addr show dev "$WEB_IFACE" 2>/dev/null \
        | awk '{print $4}' | cut -d/ -f1 | head -1 || true)"
    [ -n "$IFACE_IP" ] || die "no IPv4 address found on interface $WEB_IFACE"
    log "Interface $WEB_IFACE -> $IFACE_IP"
fi

# --- user -------------------------------------------------------------------
if ! getent group "$SERVICE_USER" >/dev/null 2>&1; then
    log "Creating system group $SERVICE_USER"
    groupadd --system "$SERVICE_USER"
fi
if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
    log "Creating system user $SERVICE_USER"
    NOLOGIN="$(command -v nologin || echo /bin/false)"
    useradd --system --gid "$SERVICE_USER" --home-dir "$INSTALL_DIR" \
        --no-create-home --shell "$NOLOGIN" "$SERVICE_USER"
fi

# --- code -------------------------------------------------------------------
if [ -d "$INSTALL_DIR/.git" ]; then
    log "Updating $INSTALL_DIR ($BRANCH)"
    git -c safe.directory="$INSTALL_DIR" -C "$INSTALL_DIR" fetch --depth 1 origin "$BRANCH"
    git -c safe.directory="$INSTALL_DIR" -C "$INSTALL_DIR" checkout -B "$BRANCH" "origin/$BRANCH"
    git -c safe.directory="$INSTALL_DIR" -C "$INSTALL_DIR" reset --hard "origin/$BRANCH"
elif [ -e "$INSTALL_DIR" ]; then
    die "$INSTALL_DIR exists but is not a git checkout; move it or use --dir"
else
    log "Cloning $REPO_URL ($BRANCH) into $INSTALL_DIR"
    mkdir -p "$(dirname "$INSTALL_DIR")"
    git clone --depth 1 --branch "$BRANCH" "$REPO_URL" "$INSTALL_DIR"
fi

# --- python env -------------------------------------------------------------
VENV="$INSTALL_DIR/.venv"

install_venv_support() {
    if command -v apt-get >/dev/null 2>&1; then
        install_pkgs python3-venv
    elif command -v dnf >/dev/null 2>&1; then
        install_pkgs python3-pip
    elif command -v yum >/dev/null 2>&1; then
        install_pkgs python3-pip
    else
        die "pip is missing in the virtualenv; install python3-venv/python3-pip"
    fi
}

ensure_venv() {
    # A previous failed install can leave a venv without pip.  Recreate it
    # rather than failing with "No module named pip".
    if [ -x "$VENV/bin/python" ] && "$VENV/bin/python" -m pip --version >/dev/null 2>&1; then
        return 0
    fi
    rm -rf "$VENV"
    if ! python3 -m venv "$VENV" >/dev/null 2>&1         || ! "$VENV/bin/python" -m pip --version >/dev/null 2>&1; then
        log "pip is missing from the virtualenv; installing venv support"
        install_venv_support
        rm -rf "$VENV"
        python3 -m venv "$VENV" || die "could not create a virtualenv"
    fi
    "$VENV/bin/python" -m pip --version >/dev/null 2>&1         || die "pip is still unavailable in $VENV; install python3-venv/python3-pip"
}

log "Installing Python dependencies"
ensure_venv
"$VENV/bin/python" -m pip install --upgrade pip >/dev/null
"$VENV/bin/python" -m pip install -r "$INSTALL_DIR/requirements.txt"

# --- config / writable dirs -------------------------------------------------
if [ ! -f "$INSTALL_DIR/config.yaml" ]; then
    cp "$INSTALL_DIR/config.example.yaml" "$INSTALL_DIR/config.yaml"
    log "Created $INSTALL_DIR/config.yaml"
fi
install -d -o "$SERVICE_USER" -g "$SERVICE_USER" \
    "$INSTALL_DIR/state" "$INSTALL_DIR/npk-cache"
chown -R "$SERVICE_USER:$SERVICE_USER" "$INSTALL_DIR"
chmod 600 "$INSTALL_DIR/config.yaml"

# --- systemd unit -----------------------------------------------------------
if [ -n "$WEB_IFACE" ]; then
    WEB_ARGS="--iface $WEB_IFACE --port $WEB_PORT"
else
    WEB_ARGS="--host $WEB_HOST --port $WEB_PORT"
    case "$WEB_HOST" in
        127.0.0.1|localhost|::1) ;;
        *) WEB_ARGS="$WEB_ARGS --allow-remote" ;;
    esac
fi
log "Writing /etc/systemd/system/$SERVICE_NAME.service"
sed -e "s|@SERVICE_USER@|$SERVICE_USER|g" \
    -e "s|@INSTALL_DIR@|$INSTALL_DIR|g" \
    -e "s|@WEB_ARGS@|$WEB_ARGS|g" \
    "$INSTALL_DIR/deploy/mikrotik-patcher.service" \
    > "/etc/systemd/system/$SERVICE_NAME.service"
chmod 644 "/etc/systemd/system/$SERVICE_NAME.service"

systemctl daemon-reload
systemctl enable "$SERVICE_NAME" >/dev/null
if [ "$START" = 1 ]; then
    systemctl restart "$SERVICE_NAME"
fi

# --- summary ----------------------------------------------------------------
URL_HOST="$WEB_HOST"
if [ -n "$WEB_IFACE" ]; then
    URL_HOST="$(ip -4 -o addr show dev "$WEB_IFACE" 2>/dev/null \
        | awk '{print $4}' | cut -d/ -f1 | head -1 || true)"
    [ -n "$URL_HOST" ] || URL_HOST="$WEB_IFACE"
fi
case "$URL_HOST" in
    0.0.0.0) URL_HOST="$(hostname -I 2>/dev/null | awk '{print $1}')" ;;
esac

echo
log "MikroTik CPE Patcher installed"
echo "  URL:       http://${URL_HOST}:${WEB_PORT}/"
echo "  Config:    $INSTALL_DIR/config.yaml"
echo "  Service:   systemctl status $SERVICE_NAME"
echo "  Logs:      journalctl -u $SERVICE_NAME -f"
echo "  Restart:   systemctl restart $SERVICE_NAME"
echo "  Update:    re-run this installer"
echo
if [ -n "$WEB_IFACE" ]; then
    warn "The web UI is exposed on interface $WEB_IFACE. It has no login; its"
    warn "token only prevents cross-site requests. Firewall it to trusted hosts."
fi
if [ "$START" = 0 ]; then
    echo "  Start now: systemctl start $SERVICE_NAME"
fi
