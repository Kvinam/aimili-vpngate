#!/usr/bin/env bash
# AimiliVPN Rust 一键安装 / 升级 / 卸载脚本（systemd 原生版，无 Docker、无 Python）
set -Eeuo pipefail

REPO="${AIMILI_REPO:-Kvinam/aimili-vpngate}"
VERSION="${AIMILI_VERSION:-latest}"
BINARY_SRC=""
UNINSTALL=0
PURGE=0
UI_HOST="127.0.0.1"
UI_PORT_REQ=""
PROXY_PORT_REQ=""
INIT_SLOTS=0

INSTALL_BIN="/usr/local/bin/aimili"
INSTALL_ML="/usr/local/bin/ml"
CONF_DIR="/etc/aimili"
CONF_FILE="$CONF_DIR/config.toml"
DATA_DIR="/var/lib/aimili"
SERVICE_FILE="/etc/systemd/system/aimili.service"

log() { printf '\033[1;36m[Aimili]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[Aimili 警告]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31m[Aimili 错误]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
用法: bash install.sh [选项]
  --binary <path>         使用本地编译好的 aimili 二进制安装（跳过下载）
  --repo <owner/name>     GitHub 仓库（默认 Kvinam/aimili-vpngate，或 AIMILI_REPO）
  --version <tag>         指定 Release 版本（默认 latest，或 AIMILI_VERSION）
  --ui-host <ip>          面板监听地址（默认 127.0.0.1；与 3x-ui 同机推荐）
  --ui-port <port>        指定面板端口（默认从 8787 起自动选空闲端口）
  --proxy-port <port>     指定主代理端口（默认从 7928 起自动选空闲端口）
  --slots <N>             首次安装时默认启用的附加多出口槽位数（默认 0，可在面板添加）
  --noninteractive        非交互模式（不提问，自动生成初始账号密码）
  --uninstall             停止并卸载程序和服务（保留 /etc/aimili 和 /var/lib/aimili）
  --purge                 完全卸载并删除配置与数据
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary) BINARY_SRC="${2:-}"; shift 2 ;;
    --repo) REPO="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    --ui-host) UI_HOST="${2:-}"; shift 2 ;;
    --ui-port) UI_PORT_REQ="${2:-}"; shift 2 ;;
    --proxy-port) PROXY_PORT_REQ="${2:-}"; shift 2 ;;
    --slots) INIT_SLOTS="${2:-0}"; shift 2 ;;
    --noninteractive) shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --purge) UNINSTALL=1; PURGE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "未知参数: $1（使用 --help 查看帮助）" ;;
  esac
done

[[ "${EUID:-$(id -u)}" -eq 0 ]] || die "请以 root 身份运行（sudo bash install.sh ...）"
command -v systemctl >/dev/null 2>&1 || die "当前系统没有 systemd，本脚本面向原生 systemd 部署。"
[[ "$(uname -s)" == "Linux" ]] || die "仅支持 Linux 系统。"

cleanup_orphan_rs_openvpn() {
  local p
  for p in /proc/[0-9]*; do
    [[ -r "$p/environ" ]] || continue
    if tr '\0' '\n' < "$p/environ" 2>/dev/null | grep -qx 'AIMILI_RS_OWNER=aimili-rs-v3'; then
      local pid="${p#/proc/}"
      warn "清理残留的 Aimili Rust OpenVPN 进程 PID=$pid"
      kill -TERM "$pid" 2>/dev/null || true
    fi
  done
}

if [[ "$UNINSTALL" -eq 1 ]]; then
  log "停止并卸载 AimiliVPN Rust 服务…"
  systemctl stop aimili 2>/dev/null || true
  systemctl disable aimili 2>/dev/null || true
  rm -f "$SERVICE_FILE" "$INSTALL_BIN" "$INSTALL_ML"
  systemctl daemon-reload || true
  cleanup_orphan_rs_openvpn
  sleep 1
  if [[ "$PURGE" -eq 1 ]]; then
    rm -rf -- "$CONF_DIR" "$DATA_DIR"
    log "已完全卸载并删除配置和数据目录。"
  else
    log "已卸载程序和 systemd 服务。保留配置：$CONF_FILE，数据：$DATA_DIR。"
  fi
  exit 0
fi

arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) arch_tag="x86_64" ;;
  *) die "当前发布包提供 x86_64 架构二进制（检测到 $arch）。可在其他架构源码编译后使用 --binary 安装。" ;;
esac

need_pkgs=()
command -v openvpn >/dev/null 2>&1 || need_pkgs+=(openvpn)
command -v ip >/dev/null 2>&1 || need_pkgs+=(iproute2)
[[ -d /etc/ssl/certs ]] || need_pkgs+=(ca-certificates)
if [[ ${#need_pkgs[@]} -gt 0 ]]; then
  log "安装缺失的系统基础组件: ${need_pkgs[*]}"
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -y || warn "apt-get update 未完全成功，继续尝试安装…"
    DEBIAN_FRONTEND=noninteractive apt-get install -y "${need_pkgs[@]}" ca-certificates
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y "${need_pkgs[@]}" ca-certificates
  elif command -v yum >/dev/null 2>&1; then
    yum install -y "${need_pkgs[@]}" ca-certificates
  else
    die "缺少 ${need_pkgs[*]} 且无法自动识别包管理器，请手动安装后重试。"
  fi
fi
[[ -e /dev/net/tun ]] || die "/dev/net/tun 不存在。请在宿主机开启 TUN/TAP。"

TMP_DIR="$(mktemp -d /tmp/aimili-install.XXXXXX)"
trap 'rm -rf -- "$TMP_DIR"' EXIT

if [[ -n "$BINARY_SRC" ]]; then
  [[ -f "$BINARY_SRC" ]] || die "本地二进制不存在: $BINARY_SRC"
  install -m 0755 "$BINARY_SRC" "$TMP_DIR/aimili"
  log "使用本地二进制: $BINARY_SRC"
else
  log "从 GitHub Release 下载（$REPO，版本 $VERSION）…"
  if [[ "$VERSION" == "latest" ]]; then
    URL="https://github.com/${REPO}/releases/latest/download/aimilivpn-${arch_tag}-linux-musl.tar.gz"
  else
    [[ "$VERSION" == v* ]] || VERSION="v$VERSION"
    URL="https://github.com/${REPO}/releases/download/${VERSION}/aimilivpn-${arch_tag}-linux-musl.tar.gz"
  fi
  if command -v curl >/dev/null 2>&1; then
    curl -fL --retry 2 --connect-timeout 15 --max-time 180 -o "$TMP_DIR/pkg.tar.gz" "$URL" || die "下载失败: $URL"
  elif command -v wget >/dev/null 2>&1; then
    wget -O "$TMP_DIR/pkg.tar.gz" "$URL" || die "下载失败: $URL"
  else
    die "缺少 curl 或 wget，无法下载 Release 包。"
  fi
  tar -xzf "$TMP_DIR/pkg.tar.gz" -C "$TMP_DIR"
  FOUND_BIN="$(find "$TMP_DIR" -type f -name aimili | head -n 1)"
  [[ -n "$FOUND_BIN" ]] || die "压缩包内未找到可执行文件 aimili。"
  install -m 0755 "$FOUND_BIN" "$TMP_DIR/aimili"
fi

if systemctl is-active --quiet aimili 2>/dev/null; then
  log "停止正在运行的旧 Aimili 服务…"
  systemctl stop aimili || true
fi
install -m 0755 "$TMP_DIR/aimili" "$INSTALL_BIN"
ln -sf "$INSTALL_BIN" "$INSTALL_ML"
chmod 0755 "$INSTALL_BIN"

port_free() {
  local p="$1"
  if command -v ss >/dev/null 2>&1; then
    ! ss -ltnH 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$p$"
  else
    return 0
  fi
}
pick_port() {
  local p="$1"
  while (( p < 65535 )); do
    if port_free "$p"; then echo "$p"; return 0; fi
    p=$((p + 1))
  done
  die "找不到空闲端口"
}

mkdir -p "$CONF_DIR" "$DATA_DIR"
chmod 0700 "$CONF_DIR" "$DATA_DIR"

if [[ ! -f "$CONF_FILE" ]]; then
  UI_PORT="${UI_PORT_REQ:-$(pick_port 8787)}"
  PROXY_PORT="${PROXY_PORT_REQ:-$(pick_port 7928)}"
  ACTIVE_TOML=""
  if [[ "$INIT_SLOTS" =~ ^[0-9]+$ && "$INIT_SLOTS" -gt 0 ]]; then
    items=()
    for (( i=0; i<INIT_SLOTS && i<64; i++ )); do items+=("$i"); done
    ACTIVE_TOML="$(IFS=', '; echo "${items[*]}")"
  fi
  cat > "$CONF_FILE" <<EOF
[ui]
host = "$UI_HOST"
port = $UI_PORT
username = "admin"
trust_loopback = true

[proxy]
main_host = "127.0.0.1"
main_port = $PROXY_PORT
slot_host = "127.0.0.1"
slot_port_base = 17928

[routing]
enabled = true

[multi_exit]
active_slots = [$ACTIVE_TOML]
paused_slots = []
ip_type = "residential"

[network]
mode = "auto"
EOF
  chmod 0600 "$CONF_FILE"
  log "已生成初始配置: $CONF_FILE"
else
  log "检测到已有配置，保留原有端口与账号设置: $CONF_FILE"
fi

cat > "$SERVICE_FILE" <<'EOF'
[Unit]
Description=AimiliVPN Rust Multi-Exit VPNGate Gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=/usr/local/bin/aimili --config /etc/aimili/config.toml run
Restart=on-failure
RestartSec=5s
TimeoutStopSec=25s
KillSignal=SIGTERM
KillMode=mixed
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable aimili >/dev/null 2>&1 || true
systemctl start aimili

log "等待服务端口就绪…"
REAL_UI_PORT="$(awk -F'=' '{k=$1; gsub(/ /,"",k)} k=="[ui]"{s=1;next} index(k,"[")==1{s=0} s==1 && k=="port" {v=$2; gsub(/ /,"",v); print v}' "$CONF_FILE")"
REAL_UI_PORT="${REAL_UI_PORT:-8787}"
READY=0
for _ in $(seq 1 30); do
  if systemctl is-active --quiet aimili; then
    if (exec 3<>"/dev/tcp/127.0.0.1/$REAL_UI_PORT") 2>/dev/null; then
      exec 3>&- || true
      READY=1
      break
    fi
  fi
  sleep 1
done

if [[ "$READY" -ne 1 ]]; then
  warn "服务端口在 30 秒内未就绪，最近日志如下："
  journalctl -u aimili --no-pager -n 40 || true
  die "安装后启动检查未通过。可执行 journalctl -u aimili -f 查看详情。"
fi

REAL_PROXY_PORT="$(awk -F'=' '{k=$1; gsub(/ /,"",k)} k=="[proxy]"{s=1;next} index(k,"[")==1{s=0} s==1 && k=="main_port" {v=$2; gsub(/ /,"",v); print v}' "$CONF_FILE")"
REAL_PROXY_PORT="${REAL_PROXY_PORT:-7928}"

echo
echo "============================================================"
echo "  AimiliVPN Rust 安装并启动成功！"
echo "  状态查看: aimili status    或    ml status"
echo "  自检命令: aimili selfcheck"
echo "  管理菜单: ml"
echo "------------------------------------------------------------"
echo "  管理面板（本机监听）: http://127.0.0.1:$REAL_UI_PORT"
echo "  本地浏览器访问请做 SSH 隧道转发，例如在你电脑上执行："
echo "      ssh -L $REAL_UI_PORT:127.0.0.1:$REAL_UI_PORT root@<服务器地址>"
echo "  然后浏览器打开 http://127.0.0.1:$REAL_UI_PORT"
echo "------------------------------------------------------------"
echo "  主代理地址（供同机 3x-ui 添加 Socks 出站）: 127.0.0.1:$REAL_PROXY_PORT"
echo "  多出口附加槽位端口: 从 17928 开始（在面板「多出口」中添加/配置）"
PW_FILE="$DATA_DIR/initial_admin_password.txt"
if [[ -f "$PW_FILE" ]]; then
  echo "  初始面板账号: admin"
  echo "  初始面板密码: $(cat "$PW_FILE")"
  echo "  （首次在网页登录成功后，初始密码文件会自动删除；也可执行 ml password 修改）"
else
  echo "  如需重设面板密码: ml password"
fi
echo "============================================================"
