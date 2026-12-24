#!/usr/bin/env bash
# AimiliVPN Rust 一键安装 / 升级 / 卸载脚本（systemd 原生版）
set -Eeuo pipefail

REPO="${AIMILI_REPO:-Kvinam/aimili-vpngate}"
VERSION="${AIMILI_VERSION:-latest}"
BINARY_SRC=""
UNINSTALL=0
PURGE=0
NONINTERACTIVE=0
UI_HOST="127.0.0.1"
UI_PORT_REQ=""
PROXY_PORT_REQ=""
UI_USER="admin"
UI_PASS=""
TRUST_LOOPBACK="true"
INIT_SLOTS=0
UI_HOST_GIVEN=0
UI_PORT_GIVEN=0
UI_USER_GIVEN=0
UI_PASS_GIVEN=0
TRUST_GIVEN=0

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
  默认交互安装（从终端 /dev/tty 读取输入；管道 curl | bash 也可正常交互）：
    依次询问面板监听地址、面板端口（默认 8787）、账号密码、回环免登录开关。

选项参数（显式传入的参数在交互模式下不再重复询问）：
  --binary <path>            使用本地编译好的 aimili 二进制安装（跳过下载）
  --repo <owner/name>        GitHub 仓库（默认 Kvinam/aimili-vpngate）
  --version <tag>            指定 Release 版本（默认 latest）
  --ui-host <地址>           面板监听地址：127.0.0.1 / 0.0.0.0 / ::
  --ui-port <port>           指定面板端口（默认交互输入 8787，非交互自动选空闲）
  --proxy-port <port>        指定主代理端口（默认从 7928 起自动选空闲端口）
  --ui-username <name>       面板账号（默认 admin）
  --ui-password <pass>       面板密码（至少 6 位；留空则随机生成）
  --trust-loopback <bool>    本机回环免登录：true / false（默认 true）
  --slots <N>                首次安装时默认启用的附加多出口槽位数（默认 0）
  --noninteractive           非交互全自动模式（不询问任何选项）
  --uninstall                停止并卸载程序和服务（保留配置和数据）
  --purge                    完全卸载并删除配置和数据
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary) BINARY_SRC="${2:-}"; shift 2 ;;
    --repo) REPO="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    --ui-host) UI_HOST="${2:-}"; UI_HOST_GIVEN=1; shift 2 ;;
    --ui-port) UI_PORT_REQ="${2:-}"; UI_PORT_GIVEN=1; shift 2 ;;
    --proxy-port) PROXY_PORT_REQ="${2:-}"; shift 2 ;;
    --ui-username|--username) UI_USER="${2:-}"; UI_USER_GIVEN=1; shift 2 ;;
    --ui-password|--password) UI_PASS="${2:-}"; UI_PASS_GIVEN=1; shift 2 ;;
    --trust-loopback)
      case "${2:-}" in
        true|yes|1|on) TRUST_LOOPBACK="true" ;;
        false|no|0|off) TRUST_LOOPBACK="false" ;;
        *) die "--trust-loopback 只支持 true 或 false" ;;
      esac
      TRUST_GIVEN=1; shift 2 ;;
    --slots) INIT_SLOTS="${2:-0}"; shift 2 ;;
    --noninteractive) NONINTERACTIVE=1; shift ;;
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
gen_pass() {
  local h
  h="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  printf '%s' "${h:0:16}"
}
prompt_line() {
  printf '%s' "$1" > /dev/tty
  local v=""
  IFS= read -r v < /dev/tty || true
  printf '%s' "$v"
}
prompt_secret() {
  printf '%s' "$1" > /dev/tty
  local v=""
  IFS= read -r -s v < /dev/tty || true
  printf '\n' > /dev/tty
  printf '%s' "$v"
}

HAS_TTY=0
if [[ "$NONINTERACTIVE" -eq 0 && "${AIMILI_NONINTERACTIVE:-0}" != "1" && -r /dev/tty && -w /dev/tty ]]; then
  HAS_TTY=1
fi

TMP_DIR="$(mktemp -d /tmp/aimili-install.XXXXXX)"
trap 'rm -rf -- "$TMP_DIR"' EXIT

if [[ -n "$BINARY_SRC" ]]; then
  [[ -f "$BINARY_SRC" ]] || die "本地二进制不存在: $BINARY_SRC"
  STAGE_BIN="$BINARY_SRC"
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
  STAGE_BIN="$(find "$TMP_DIR" -type f -name aimili | head -n 1)"
  [[ -n "$STAGE_BIN" ]] || die "压缩包内未找到可执行文件 aimili。"
fi

if systemctl is-active --quiet aimili 2>/dev/null; then
  log "停止正在运行的旧 Aimili 服务…"
  systemctl stop aimili || true
fi
install -m 0755 "$STAGE_BIN" "$INSTALL_BIN"
ln -sf "$INSTALL_BIN" "$INSTALL_ML"
chmod 0755 "$INSTALL_BIN"

mkdir -p "$CONF_DIR" "$DATA_DIR"
chmod 0700 "$CONF_DIR" "$DATA_DIR"

RECONFIGURE=1
if [[ -f "$CONF_FILE" ]]; then
  RECONFIGURE=0
  if [[ "$HAS_TTY" -eq 1 ]]; then
    printf '\n检测到已有配置: %s\n' "$CONF_FILE" > /dev/tty
    ans="$(prompt_line '保留现有端口与账号设置直接升级？[Y/n]: ')"
    case "$ans" in
      n|N|no|NO) RECONFIGURE=1 ;;
      *) RECONFIGURE=0 ;;
    esac
  fi
fi

if [[ "$RECONFIGURE" -eq 1 ]]; then
  # 1) Listen host
  if [[ "$UI_HOST_GIVEN" -eq 0 && "$HAS_TTY" -eq 1 ]]; then
    while true; do
      printf '\n请选择面板监听地址：\n  1) 127.0.0.1  （仅本机 / SSH 隧道访问，默认）\n  2) 0.0.0.0    （IPv4 全网卡监听）\n  3) ::         （IPv4 + IPv6 双栈监听；纯 IPv6 VPS 外网访问选此项）\n' > /dev/tty
      ch="$(prompt_line '请选择 [1/2/3]（默认 1）: ')"
      case "$ch" in
        ""|1) UI_HOST="127.0.0.1"; break ;;
        2) UI_HOST="0.0.0.0"; break ;;
        3) UI_HOST="::"; break ;;
        *) printf '无效输入，请输入 1、2 或 3。\n' > /dev/tty ;;
      esac
    done
  fi

  # 2) Panel port (default 8787)
  if [[ "$UI_PORT_GIVEN" -eq 1 ]]; then
    UI_PORT="$UI_PORT_REQ"
  elif [[ "$HAS_TTY" -eq 1 ]]; then
    DEF_PORT="8787"
    if ! port_free "$DEF_PORT"; then
      DEF_PORT="$(pick_port 8787)"
      printf '端口 8787 当前被占用，推荐空闲端口 %s。\n' "$DEF_PORT" > /dev/tty
    fi
    while true; do
      p_in="$(prompt_line "面板端口 [$DEF_PORT]: ")"
      p_val="${p_in:-$DEF_PORT}"
      if ! [[ "$p_val" =~ ^[0-9]+$ ]] || (( p_val < 1 || p_val > 65535 )); then
        printf '端口必须是 1-65535 的数字，请重新输入。\n' > /dev/tty
        continue
      fi
      if ! port_free "$p_val"; then
        printf '端口 %s 已被占用，请换一个端口。\n' "$p_val" > /dev/tty
        continue
      fi
      UI_PORT="$p_val"
      break
    done
  else
    UI_PORT="$(pick_port 8787)"
  fi

  # 3) Username
  if [[ "$UI_USER_GIVEN" -eq 0 && "$HAS_TTY" -eq 1 ]]; then
    u_in="$(prompt_line "面板账号 [$UI_USER]: ")"
    if [[ -n "$u_in" ]]; then UI_USER="$u_in"; fi
  fi

  # 4) Password (min 6 chars, blank auto-generates)
  if [[ "$UI_PASS_GIVEN" -eq 0 ]]; then
    if [[ "$HAS_TTY" -eq 1 ]]; then
      while true; do
        p1="$(prompt_secret '面板密码（至少 6 位，直接回车自动生成随机密码）: ')"
        if [[ -z "$p1" ]]; then
          UI_PASS="$(gen_pass)"
          printf '已自动生成随机密码（安装完成后显示）。\n' > /dev/tty
          break
        fi
        if (( ${#p1} < 6 )); then
          printf '密码长度不能少于 6 位，请重新输入。\n' > /dev/tty
          continue
        fi
        p2="$(prompt_secret '再次输入面板密码: ')"
        if [[ "$p1" != "$p2" ]]; then
          printf '两次输入的密码不一致，请重新输入。\n' > /dev/tty
          continue
        fi
        UI_PASS="$p1"
        break
      done
    else
      UI_PASS="$(gen_pass)"
    fi
  fi

  # 5) Loopback trust free-login switch
  if [[ "$TRUST_GIVEN" -eq 0 && "$HAS_TTY" -eq 1 ]]; then
    while true; do
      t_ans="$(prompt_line '是否开启本机回环免登录（开启后本机访问面板免输密码，外部访问仍需登录）？[Y/n]: ')"
      case "$t_ans" in
        ""|y|Y|yes|YES) TRUST_LOOPBACK="true"; break ;;
        n|N|no|NO) TRUST_LOOPBACK="false"; break ;;
        *) printf '请输入 y 或 n。\n' > /dev/tty ;;
      esac
    done
  fi

  # Proxy main port validation
  PROXY_PORT="${PROXY_PORT_REQ:-$(pick_port 7928)}"

  "$INSTALL_BIN" --config "$CONF_FILE" init-config \
    --ui-host "$UI_HOST" \
    --ui-port "$UI_PORT" \
    --main-port "$PROXY_PORT" \
    --username "$UI_USER" \
    --password "$UI_PASS" \
    --trust-loopback "$TRUST_LOOPBACK" \
    --default-slots "$INIT_SLOTS"
else
  log "保留已有配置: $CONF_FILE"
  "$INSTALL_BIN" --config "$CONF_FILE" init-config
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

read_toml_field() {
  local section="$1" key="$2"
  awk -F'=' -v sec="[$section]" -v k="$key" '{kk=$1; gsub(/^[ \t]+|[ \t]+$/, "", kk)} kk==sec{s=1;next} index(kk,"[")==1{s=0} s==1 && kk==k {v=$2; sub(/[ \t]+#.*/, "", v); gsub(/"/,"",v); gsub(/^[ \t]+|[ \t]+$/, "", v); print v}' "$CONF_FILE"
}

REAL_UI_HOST="$(read_toml_field ui host)"; REAL_UI_HOST="${REAL_UI_HOST:-127.0.0.1}"
REAL_UI_PORT="$(read_toml_field ui port)"; REAL_UI_PORT="${REAL_UI_PORT:-8787}"
REAL_PROXY_PORT="$(read_toml_field proxy main_port)"; REAL_PROXY_PORT="${REAL_PROXY_PORT:-7928}"
REAL_TRUST="$(read_toml_field ui trust_loopback)"; REAL_TRUST="${REAL_TRUST:-true}"

log "等待服务端口就绪…"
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

echo
echo "============================================================"
echo "  AimiliVPN Rust 安装并启动成功！"
echo "  状态查看: ml status        自检: ml selfcheck"
echo "  交互菜单: ml              卸载: ml uninstall（或 ml 菜单第 7 项）"
echo "------------------------------------------------------------"
if [[ "$REAL_UI_HOST" == "127.0.0.1" ]]; then
  echo "  面板地址（仅本机回环）: http://127.0.0.1:$REAL_UI_PORT"
  echo "  本地电脑浏览器访问请做 SSH 转发："
  echo "      ssh -L $REAL_UI_PORT:127.0.0.1:$REAL_UI_PORT root@<服务器地址>"
elif [[ "$REAL_UI_HOST" == "0.0.0.0" ]]; then
  echo "  面板监听: 0.0.0.0:$REAL_UI_PORT"
  echo "  浏览器访问: http://<服务器IPv4地址>:$REAL_UI_PORT"
  echo "  （请确认云安全组/防火墙已放行 TCP $REAL_UI_PORT）"
else
  echo "  面板监听: [::]:$REAL_UI_PORT （IPv4 + IPv6 双栈）"
  echo "  浏览器访问: http://[服务器IPv6地址]:$REAL_UI_PORT"
  echo "  （请确认云安全组/防火墙已放行 TCP $REAL_UI_PORT）"
fi
echo "  本机回环免登录: $REAL_TRUST"
echo "------------------------------------------------------------"
echo "  主代理地址: 127.0.0.1:$REAL_PROXY_PORT"
echo "  附加多出口槽位端口: 从 17928 起（面板「多出口面板」中添加）"
if [[ "$RECONFIGURE" -eq 1 ]]; then
  FINAL_USER="$(read_toml_field ui username)"
  echo "  面板账号: ${FINAL_USER:-$UI_USER}"
  if [[ -n "$UI_PASS" ]]; then
    echo "  面板密码: $UI_PASS"
  fi
else
  PW_FILE="$DATA_DIR/initial_admin_password.txt"
  if [[ -f "$PW_FILE" ]]; then
    echo "  初始面板账号: admin"
    echo "  初始面板密码: $(cat "$PW_FILE")"
  else
    echo "  如需重设面板密码: ml password"
  fi
fi
echo "============================================================"
