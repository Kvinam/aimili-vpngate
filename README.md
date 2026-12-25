# AimiliVPN · Rust 多出口网关

基于 [OpenMili/aimili-vpngate](https://github.com/OpenMili/aimili-vpngate)（产品基线与 IP 分类模型）与 [Guli-Joy/aimili-vpngate](https://github.com/Guli-Joy/aimili-vpngate)（多出口产品模型）使用 **Rust** 全新实现的多出口代理网关。

主分支已**全面转向 Rust**：不包含 Python 运行代码，**不依赖 Docker**，底层隧道调用系统原生 `openvpn` 二进制。历史 Python 版保留在 `legacy-python` 分支与 `v2.1.10` tag 中。

## 核心特性

- **多出口隔离**：主出口（默认 `127.0.0.1:7928`）+ 最多 64 个附加槽位（默认 `17928 + i`）。每个槽位拥有独立 OpenVPN 进程、独立 `tun`、独立策略路由表（`200+i`）与 `ip rule`、独立本地代理监听。
- **Guli 多出口能力对齐**：
  - **国家选择**：两位代码（`JP,KR`）或中文国名（`日本`），全局默认 + 每槽独立覆盖。
  - **IP 类型三态筛选**：不限 / 仅住宅·移动 / 仅机房 IP。Guli 原版槽位只有“仅住宅”布尔开关（关闭即允许机房混合补位），本实现额外支持“只用机房 IP”；同时兼容原 `residential_only` 开关 API。分类沿用 OpenMili 的 `ipquery.io` → `ipapi.is` → `ipverse ASN` 规则与缓存/限流退避。
  - **ISP 运营商过滤**：匹配 `owner` / `as_name` / `asn` 关键字，支持全局与逐槽覆盖。
  - **节点指派与锁定（pin）**：可指派到已有槽位或用指定 IP 新建槽位；锁定节点优先使用，失效时自动回退保连通；锁定槽位出口假活只提示不强切；手动换 IP 自动解除锁定。
  - **真实出口巡检与自动漂移**：直接经槽位 SOCKS5 端口请求出口 IP 接口验证真实转发。连续失败达阈值后冷却坏节点并自动漂移；主连接切换后主动断开下游旧连接（3x-ui/Xray 无需手动重启）。
  - **生命周期与索引稳定**：显式启用索引 + 暂停集合模型，停止/启动/删除/新增不重排其他槽位的端口。
  - **3x-ui / Xray 出站导出**：`/api/exit_slots/3xui` 导出 Xray `outbounds` + `routing.rules` 模板和各槽代理 URL。
- **协议支持**：单端口同时支持 SOCKS5（支持认证）、HTTP CONNECT 与普通 HTTP 代理请求；异步双向转发、半关闭、空闲超时与连接数限制。
- **分层节点检测**：TCP 端口粗筛（UDP 不粗筛避免误杀）→ 隔离测试 `tun` 跑 OpenVPN → 临时本地代理实测出口转发通过才标为 `available`。
- **原生 IPv6-only / DNS64 / NAT64 支持**（不改 `/etc/resolv.conf`）：
  - 自动检测 IPv6-only 环境，探测系统各 IPv6 DNS 找出真正支持 DNS64 合成的服务器并收集全部合法 `/96` 前缀（规避 `options rotate` 下部分普通 DNS 不合成导致的随机失败）。
  - 外层 API 与 OpenVPN `remote` 地址通过 Rust 自带 DNS 客户端查 DNS64 并按 RFC 6052 合成 NAT64 IPv6；HTTPS 保留原域名 SNI。IPv6-only 默认优先 TCP 隧道（`tcp6-client` 经 NAT64 更稳）。
  - 隧道内外 DNS 分离：隧道内 A 查询走对应 `tun` 并发竞速多个 DNS 并做 TTL 缓存，绝不把外层 NAT64 地址带进隧道，隧道未就绪时拒绝直连避免泄露。
  - `rp_filter=0` 引用计数管理，最后一个隧道退出时恢复系统原值；异常终止后重启自动清理残留规则。

## 安装（Linux x86_64 + systemd）

需要 root 权限与 `/dev/net/tun`。安装脚本会自动检查并安装缺失的 `openvpn`、`iproute2`、`ca-certificates` 系统组件，全程 **systemd 原生部署**。

方式一：一行命令交互安装（推荐）：

```bash
curl -fsSL https://raw.githubusercontent.com/Kvinam/aimili-vpngate/main/install.sh | bash
```

即使通过管道执行，脚本也会通过 `/dev/tty` 依次向你提问确认：

1. **面板监听地址**：`127.0.0.1`（仅本机/SSH 隧道，默认）、`0.0.0.0`（IPv4 全网卡）、`::`（IPv4+IPv6 双栈，纯 IPv6 VPS 外网访问选此项）。
2. **面板端口**：默认 `8787`，若被占用会推荐空闲端口，也可自定义输入。
3. **面板账号**：默认 `admin`。
4. **面板密码**：隐藏输入 + 二次确认（至少 6 位；直接回车自动生成随机密码并在结束时打印）。
5. **回环信任免登录**：可选是否开启（默认开启 `Y`；开启后本机回环访问面板免密码，外网访问仍需账号密码登录）。

也支持完全非交互自动安装（跳过所有提问，自动生成密码并打印）：

```bash
curl -fsSL https://raw.githubusercontent.com/Kvinam/aimili-vpngate/main/install.sh | bash -s -- --noninteractive
```

方式二：使用本地编译好的静态二进制安装：

```bash
sudo ./install.sh --binary ./aimili --noninteractive
```

常用参数：`--ui-host`、`--ui-port`、`--ui-username`、`--ui-password`、`--trust-loopback true|false`、`--slots`、`--version`。显式传入的参数在交互模式下会自动跳过对应提问。已有配置升级时默认保留原设置（交互模式下也可选择重新配置）。

## 与 3x-ui 同机使用

1. 主出口：在 x-ui 添加 Socks 出站，地址 `127.0.0.1`，端口 `7928`。
2. 多出口：在面板「多出口面板」新增槽位并设置国家、住宅/机房或 ISP。点击「3x-ui 出站导出」复制 `outbounds` 合并进 Xray 配置并把 `routing.rules` 的 `inboundTag` 改为实际入站标签，或按 `slots_meta` 的 `127.0.0.1:端口` 逐个添加 Socks 出站。
3. 若配置了代理认证，导出的 socks outbound 会自动附带 `users` 用户名密码。

## 节点探测并发与状态

- 完整 OpenVPN 探测统一使用全局共享信号量，并发数由 `[openvpn].probe_workers` 控制（默认 4）。可在右上角「网络与账号 → DNS64 / NAT64 网络适配」中调整（网页范围 1–8），**保存后立即生效并写入 `config.toml` 持久化，无需重启服务、不断开主隧道**。调大立即放行更多排队任务，调小会等正在跑的探测自然释放名额后平滑收缩。
- 节点状态区分「排队中」（已入队、等待并发名额）和「检测中」（已拿到名额、真正在执行预筛/OpenVPN 拨号）。节点列表顶部汇总的「检测中」数字包含「检测中 + 排队中 + 未检测」三类未完成探测的节点（悬停可看明细）；终端 `ml status` 同步使用这一口径。
- TCP 预筛采用**多地址并发竞速 + 总超时封顶 5 秒**（含 DNS/NAT64 地址解析），谁先连通用谁的 RTT，其余连接立即取消；5 秒内无地址可达即判预筛失败，不再让单个死节点长时间白占并发名额。服务重启时也会清理上次退出遗留的「检测中 / 排队中」残留状态。
## 批量导出 SOCKS5

- 顶部工具栏「Socks5 导出」与多出口卡片右上角「批量导出 Socks5」打开导出弹窗，支持三种格式：`socks5://[user:pass@]host:port`、`host:port`、`host:port:user:pass`。
- 可勾选是否包含主代理与任意槽位（全选/全不选），并按状态过滤（全部 / 仅隧道 up / 仅出口正常）；启用代理认证时可选是否嵌入账号密码（URL 特殊字符自动 percent 编码）。
- 「地址覆盖」可把默认本地 `127.0.0.1` 替换为服务器 IP / IPv6 / 域名，方便导出给外部电脑或手机客户端连接；支持实时预览、一键复制（含弹窗标题栏「复制内容」）和下载 `aimili-socks5.txt`。
- 后端接口 `POST /api/export_socks5`（走既有面板鉴权），密码在服务端读取嵌入，不暴露到前端页面状态中。
## 节点来源与拉取模式

- **默认网络源**：VPNGate 官方实时 CSV（`https://www.vpngate.net/api/iphone/`，`url[0]`）与 OpenMili Pages 镜像（`https://openmili.github.io/aimili-vpngate/vpngate.csv`，`url[1]`）。
- **多源合并模式（默认 `fetch_mode = "merge"`）**：并发拉取所有 HTTP(S) 源，合并各源有效节点并按节点 ID（`国家_IP_端口_协议`）去重取并集；重复节点优先保留 URL 列表靠前（官方源）的元数据，离线缓存快照保存最高优先级成功源的原始 CSV。默认 `max_scan_rows = 300`（`0` 表示不限，上限 5000），合并后超过上限时按各源轮换（round-robin）公平取样，避免单一源挤满配额。
- **合并等待窗口 `api_merge_window_secs`（默认 20 秒，范围 3–60）**：所有源全部完成时立即返回（不空等窗口）；若最快源先成功，最多再等该窗口等其他源完成，超时后取消未完成的慢源并返回已收集到的并集。若窗口结束时**还没有任何源成功**，会继续等待直到单请求超时（`api_fetch_timeout_secs`，默认 25 秒），尽量拿到慢速官方源，而不是过早回退旧缓存。
- **兼容并发竞速模式（`fetch_mode = "race"`）**：保留旧的“谁先成功用谁、立即取消其余源”行为。
- **官方源 HTTPS 兼容回退**：`www.vpngate.net` 官方 HTTPS 目前仅支持 TLS 1.2 CBC 套件（无 AEAD），纯 Rust `rustls` 不支持 CBC 会被对方重置连接；单源请求在 `reqwest` 失败时会自动回退调用系统 `curl`（OpenSSL 握手、保留系统 CA 证书严格校验，不降级为明文 HTTP），仍失败才计入部分源失败并合并其余成功源。同时 OpenVPN 启动参数补齐 OpenMili 同款的 `--remote-cert-tls server` 服务端证书 EKU 校验。
- **离线兜底顺序**：所有网络源失败时，依次回退本地缓存快照 `/var/lib/aimili/vpn_cache.csv`（`local_cache_snapshot`）和程序内置打包的 `mirror/vpngate.csv`（`bundled_mirror`）。
- **过期源自动清理与配置入口**：上游 OpenMili 自 2026-11-27 起只更新 Pages 不再更新 `main` 分支的 `mirror/vpngate.csv`，配置规范化会在仍有其他源时自动剔除该陈旧 Raw 地址，并对 `api_urls` 去空白、去重。面板右上角「网络与账号 → 节点来源与拉取」可直接编辑源 URL、拉取模式、合并窗口和池子上限，**保存即时生效（无需重启服务）并自动触发一次后台节点拉取**；日志/提示中的来源会显示每个源各自解析出的节点数（如 `多源合并[url[0](98)+url[1](99)]`）。

## IP 类型识别规则

按三源顺序判定：先 `api.ipquery.io`，失败后 `api.ipapi.is`，仍为未知时再查 `ipverse/as-ip-blocks` 的 ASN 类别：
- **移动网络**：任一源标记 `is_mobile`。
- **住宅/固定宽带**：`ipverse` ASN 类别为 `isp`（运营商宽带网络）且不属于 VPN 官方机构机房。
- **机房 / 机构服务器 IP（非住宅）**：IP 库标记数据中心，或属于机房/VPN 服务商机房，或属于 **SoftEther / 筑波大学官方 VPN 自建服务器（`AS36599`）** 以及 `education_research`（教育科研网络）等学术机构网络。这类节点部署在学校/机构机房而非家庭住宅，统一归入「机房」类，避免污染「仅住宅/移动」筛选。
- 缓存版本升级（`IP_CLASSIFICATION_VERSION`）会自动重算旧分类缓存；仍为「未知」的条目每 5 分钟后台重查一次。
## 节点池探测调度与日志降噪

- 后台只在存在「未检测」节点或冷却到期节点时批量工作：**可用节点 20 分钟复验一次，失败节点冷却 10 分钟后再自动重试**；全部节点近期测过时后台降为每 60 秒轻量巡检一次，不再每 3–4 秒反复重锤已知失败节点。手动「复测」/指定批次不受冷却限制，随时可测。探测结果跨列表刷新保留，不再每 5 分钟被重置回「未检测」。
- 隧道 DNS 查询把节点推送的 DNS 与公共 DNS（`8.8.8.8`、`1.1.1.1`、`9.9.9.9` 等）交叉混排后同时竞速，避免被 5 个坏推送 DNS 占满查询名额；自动过滤回环地址。测试隧道复用 `tun50..tun89` 前后都会清理对应 DNS 缓存（含负缓存），杜绝上一个死节点的 DNS 失败污染下一个节点。
- 候选探测中单个出口接口请求失败默认降为 `DEBUG` 日志（不在默认 INFO 日志里刷屏），具体失败原因完整保存在节点行状态徽章的悬停提示（`probe_message`）中；主连接、多出口槽位的真实异常仍正常以 `WARN` 记录。如需排查候选探测逐请求细节，可设 `RUST_LOG=debug` 运行。
## 主出口自动重连

- 点击「连接主出口」「自动换节点 / 重连」或在节点列表点「主连接」，都会把 `[routing].enabled` 设为 `true` 并写入 `config.toml` 持久化；后台监督循环负责进程掉线自动重连、出口不通自动切换/重试，重启服务后也会自动拨号。
- 点击「断开主连接」会明确把 `routing.enabled` 设为 `false` 并持久化，表示用户主动停用主出口：此时不会自动重连（重启服务也不会自动连），直到再次点击连接。

## 节点池统计卡片

- 节点列表顶部以 6 张统计小卡片展示：节点总数（副标题显示住宅/移动与机房构成）、可用、**正在检查**（真实正在建立隧道探测的数量）、排队中、未检测、不可用。原先单行文字中混在一起的「检测中（含未检测）」被拆分清晰，避免把未检测节点误当成正在检测；每 4 秒随概览自动刷新。

## 节点延迟说明

节点列表的延迟列区分三种来源，避免被 VPNGate CSV 自报的低 Ping 误导：

- **TCP 实测**：你服务器到节点 `IP:端口` 的真实 TCP 握手耗时（纯 IPv6/DNS64 环境下自动走已验证的 NAT64 前缀）。点击「快速测本页 TCP 延迟」秒级测完当前页，或在每次 OpenVPN 预筛/复测时自动记录。
- **隧道实测**：节点 `probe_status = available` 时显示，是通过 OpenVPN 隧道实测出口接口（ipify / ip.sb / ipinfo）的请求耗时（含隧道内 DNS 与 HTTP 往返）。主连接卡片的「隧道延迟」同理。
- **参考（原 CSV 参考）**：未实测隧道延迟时显示「参考 xx ms」，来自 VPNGate CSV 的 `Ping` 字段（测量点通常是 VPNGate 侧而非你的 VPS，且可能已过期），仅供参考，不参与「可用」状态判定。
- **紧凑延迟栏与行距**：延迟单元格改为左标签右数值的对齐网格（`TCP` / `隧道` / `参考` 标签 + 等宽数字 + `ms` 单位），主次清晰；表格行内边距收紧至 `6px 10px`，操作列合并为两行紧凑按钮（主操作行 + 槽位指派/新建同行），单节点行高显著降低，一屏可显示更多节点。状态列「未检测 / 可用 / 不可用」只由真实 OpenVPN 探测决定。

## 视觉风格：StyleKit 企业简洁风（Corporate Clean）

管理面板按 StyleKit `corporate-clean`（企业简洁风，`Theme: light`）完整规范适配，默认进入浅色企业风主题，右上角「浅色 / 深色」按钮仍可在浅色企业风与深色配套主题间切换（深色主题沿用同一套组件规则与圆角/动效约束）。

- **配色与表面**：浅灰蓝画布 `#f8fafc`、纯白卡片 `#ffffff`、1px `#e5e7eb` 描边；主行动按钮与链接统一使用 Corporate Blue `#1e40af`（纯色填充、无渐变按钮），Action Blue `#3b82f6` 仅用于焦点环与选中高亮；状态色使用 Confirm Green 与标准语义色。
- **排版与布局**：Inter（系统回退）单一字体族，字重限定 `400/500/600/700`；卡片标题 `20px/600`、正文/输入框 `16px`、标签 `14px/500`、徽章/辅助文字 `12px`；页面最大宽度 `1120px`、卡片内边距 `24px`、圆角卡片 `12px` / 按钮与输入框 `8px` / 徽章 `999px`。
- **阴影、焦点与动效**：仅使用两级浅阴影（rest `0 1px 2px rgba(15,23,42,0.06)`、hover `0 4px 12px rgba(15,23,42,0.08)`）与带 2px 偏移的焦点环（`0 0 0 2px #f8fafc, 0 0 0 4px #3b82f6`）；hover 上浮不超过 `2px`，按钮 active 缩放 `0.98` 且不位移，全部过渡与动画 `≤200ms` 且 `ease-out`；顶部导航高 `64px` 白底 1px 底边框无阴影。
- **图标与徽章**：标题图标块 `40px` 见方、`12px` 圆角浅蓝底，hover 填充企业蓝、图标变白并放大 `1.1`；状态徽章全圆角、`12px/500`、`4px 10px` 内边距并始终带小圆点，提示类徽章使用 1px 描边无底填充。
## 面板界面

管理面板为单文件内嵌零外部依赖（无 CDN、离线可用）、遵循 StyleKit Corporate Clean 设计规范的控制台：

- 顶部概览合并为一个「信息总览」外框，内部分四栏展示主出口状态、主代理入口、节点池可用统计和多出口槽位概况，仅作信息查看（窄屏自动折叠为 2×2 或单列）。
- 「主出口自动选路」合并进「主出口（默认代理）」卡片：主卡片直接展示连接信息与当前选路摘要，右上角「设置」按钮打开选路弹窗（支持 Esc、点击遮罩关闭，保存后自动关闭并刷新摘要）。
- 多出口采用「单卡片添加 + 下方出口列表」：上方一张卡片集中设置默认过滤与添加数量/单个添加；下方「出口列表」按纵向列表逐条展示每条出口的状态、节点 IP、真实出口 IP、IP 类型、代理地址与操作按钮，单槽过滤收在「过滤设置」折叠区。
- 顶部工具栏保持单行不换行（窄屏横向滑动而非错位折行）。
- **深色 / 浅色双主题**：右上角「浅色 / 深色」按钮一键切换黑/白主题，整套配色基于语义化变量适配（卡片、表单、表格、弹窗、抽屉、Toast、全屏登录页），保存在浏览器 `localStorage` 中并在页面渲染前读取，刷新/重开页面不闪屏。
- 节点列表国家代码采用小胶囊标签；点击节点 IP 可直接复制该 IP。
- 表单采用开关式复选框、自定义下拉箭头与企业蓝主按钮，卡片与按钮交互遵循克制的阴影和位移规范。
- 「DNS64 / NAT64 网络适配」「节点来源与拉取」「代理安全与面板账号」收在页面右上角「网络与账号」抽屉里，主页面更简洁；支持 `Esc` 或点击遮罩关闭。
- 响应式布局适配手机（390px 宽度无横向溢出）；节点列表表格取消内嵌固定高度（`68vh`）纵向滚动框，按「每页」数量完整渲染当前页所有行（20 / 50 / 100 行）随页面自然滚动，不再出现内部只露出约 3 行需要单独滚动的现象；窄屏表格容器仅保留横向滚动。
- 登录弹窗带品牌图标、密码「显示 / 隐藏」切换与「记住登录」开关；弹窗支持 `Esc` 键或点击遮罩关闭（登录弹窗除外）。
- 日志弹窗支持自动换行、一键刷新与清空确认；自检报告与 3x-ui 出站导出均使用卡片化弹窗展示。

## 管理命令

面板默认只监听 `127.0.0.1:8787`（回环信任免登录，非回环强制登录）。本地浏览器可通过 SSH 本地端口转发访问面板。

登录状态通过 HMAC-SHA256 签名 Cookie 保存：登录弹窗默认勾选「记住登录」，Cookie 带 `Max-Age` 与 `Expires`（默认 7 天，可在 `config.toml` 的 `[ui].session_ttl_secs` 调整），**重启 Aimili 服务或关闭浏览器后均无需重新登录**。会话签名密钥持久化在 `/var/lib/aimili/session_secret`（权限 `0600`），并与面板账号密码哈希绑定——修改面板密码/账号（含 `ml password`）后所有旧 Cookie 自动失效，需重新登录；主动「退出登录」也会立即注销当前会话并清除 Cookie。

    aimili status               # 主出口、槽位、节点池与 DNS64 状态（也支持 ml status）
    aimili selfcheck            # 自检（未全通过退出码 1）
    aimili doctor               # 环境检查
    aimili logs -f              # 跟随日志（独立文件 /var/lib/aimili/aimili.log，10MB 自动截断）
    aimili logs --clear         # 清理日志（或 ml 菜单第 8 项「清理日志」，只清本程序日志不影响其他服务）
    aimili password             # 修改面板密码（也支持 ml password 与 ml 交互菜单）
    aimili uninstall --help   # 卸载（默认保留配置；--purge 删除配置数据；--yes 免交互）
    ml uninstall              # ml uninstall 子命令或 ml 交互菜单第 7 项均可卸载
    aimili start | stop | restart
    aimili proxy-url --slot 0

配置文件：`/etc/aimili/config.toml`（`AIMILI_CONFIG` 或 `--config` 覆盖），数据目录 `/var/lib/aimili`（`AIMILI_DATA_DIR`）。

## 构建与测试

    cargo test --all-targets
    cargo clippy --all-targets -- -D warnings
    cargo fmt --all -- --check
    cargo zigbuild --release --target x86_64-unknown-linux-musl

静态产物位于 `target/x86_64-unknown-linux-musl/release/aimili`。CI 的 Release 工作流使用 cargo-zigbuild 产出 musl 静态包。

## 许可证与来源

GPL-3.0（完整文本见 `LICENSE`）。上游归属见 `NOTICE`。架构说明见 `docs/ARCHITECTURE.md`。
