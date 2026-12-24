# 架构与 Guli 功能对照说明

## 模块划分

- `src/main.rs`, `src/cli.rs`：入口、优雅停机、ml 软链接映射、CLI 子命令与交互菜单。
- `src/config.rs`, `src/util.rs`：TOML 设置模型、原子写入（0600）、标准 PBKDF2-HMAC-SHA256 密码哈希、覆盖过滤合并。
- `src/dns.rs`：DNS 报文安全解析、DNS64 服务器与多 /96 前缀发现、RFC 6052 合成、reqwest 自定义 Resolve（保留域名 SNI）、隧道内 DNS 并发竞速与 TTL 缓存、非阻塞 SO_MARK + SO_BINDTODEVICE TCP 连接（正确处理 EINPROGRESS）。
- `src/openvpn.rs`：.ovpn 清洗与 NAT64 适配（保留证书与域名验证选项）、CLI 参数生成、OpenVpnProcess 进程监督/就绪检测/优雅停止、孤儿进程清理。
- `src/routing.rs`：私有路由表与精确 pref 的 ip rule 增删、保留表保护（拒绝 253-255）、rp_filter=0 引用计数恢复、启动时清理上次残留规则。
- `src/proxy.rs`：单端口 SOCKS5 + HTTP CONNECT + HTTP 转发、认证、动态 TunnelBinding（切换时不重绑端口）、ConnRegistry 连接重置、半关闭与空闲超时、防泄露拒绝。
- `src/classify.rs`：OpenMili 同款住宅/移动/机房分类、缓存与限流退避，结果逐个即时更新。
- `src/feed.rs`, `src/filter.rs`：CSV/Base64 解析、多源并发竞速与缓存/内置镜像兜底、Guli 槽位选点纯函数。
- `src/probe.rs`：TCP 预筛 + 隔离测试 tun 的 OpenVPN + 临时 SOCKS 真实出口验证；完整回收 RAII。
- `src/engine.rs`：主出口与槽位生命周期、主/槽默认互斥选点、拨号失败冷却、假活巡检漂移、3x-ui 导出与自检。
- `src/api.rs`, `web/index.html`：Axum REST API、会话认证与回环信任、零外部依赖内嵌 Web UI。

## 数据面隔离要点

- 所有 OpenVPN 以 --route-nopull 启动并忽略 redirect-gateway / dhcp-option / IPv6 路由推送，不修改主机主路由表默认路由。
- 每个槽位使用独立私有路由表（默认 200+i）与三组规则（fwmark、oif、iif），优先级互不重叠，删除按精确 pref。
- 代理出站 socket 同时设置 SO_MARK 与 SO_BINDTODEVICE，确保进入本槽位路由表；未就绪时拒绝连接不回落公网。
- 隧道内 DNS 通过绑定到该 tun 的 socket 发送，与外层 NAT64 解析完全分开。

## Guli 功能对照

| 功能 | Guli 原版 | 本实现 |
| --- | --- | --- |
| 国家过滤（全局 / 逐槽） | 支持 | 已对齐（额外支持中文国名） |
| 住宅 vs 机房 | 住宅开关（关闭混合补位） | 兼容开关 + all/residential/hosting 三态（支持纯机房） |
| 逐槽 ISP 过滤 | 支持 | 已对齐 |
| 指派 / 锁定 pin / 失效回退 / 锁定不强切 | 支持 | 已对齐 |
| 手动换 IP 清锁定换其他 IP | 支持 | 已对齐（也排除主出口当前节点） |
| 停止/启动/删除/新增不重排索引端口 | 支持 | 已对齐 |
| 真实出口巡检、冷却、自动漂移 | 支持（curl） | 已对齐（Rust 原生 SOCKS），拨号失败也冷却 |
| 主连接 ISP 过滤与切换后断下游重连 | 支持 | 已对齐 |
| 3x-ui 导出 outbounds + routing.rules | 支持 | 已对齐，额外附 slots_meta 与认证 |
| 分层测速 | TCP 预筛 + 握手 | TCP 预筛 + 握手 + 临时端口实测出口转发 |
| DNS64 / IPv6-only | 依赖系统解析 | 原生 DNS64 发现、多前缀合成、内外层 DNS 分离 |
