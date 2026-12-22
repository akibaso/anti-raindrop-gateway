# 校园网多维 DPI 检测特征与网关侧应对方法

> 本文整理自武汉某高校校园网（雨滴科技 / Raindrop DPI 与校园网审计网关环境）的实测抓包、`nftables` 计数器、内核日志与端到端压测分析，所有主机名、真实 IP、无线 SSID 与个人设备信息均已脱敏。

---

## 1. 参考逻辑拓扑

```text
局域网多终端 (Desktop / Mobile / Background Clients, 192.168.100.0/24)
        │
        ▼
Linux 旁路/主路由网关 (192.168.100.1)
  ├─ nftables TPROXY (:1083 TCP / :1084 QUIC VN 快拒) + 物理防漏 forward DROP
  ├─ dpi-shaper (L7 UA 归一化 / 签名上传保真 / TLS 首飞黑洞自愈 / 自适应 CAKE)
  ├─ WAN 出口 TCX eBPF (TTL / IPID / TCP SYN Window / TCP Timestamp 四项统一)
  └─ CAKE SQM (WAN Egress diffserv3 wash + IFB Ingress diffserv4 dual-dsthost)
        │  (1 Gbps 有线，或经上游 5 GHz STA 无线桥接器接入校园网)
        ▼
校园网接入层 (BRAS / 雨滴科技 Raindrop DPI 审计设备)
        ▼
Internet
```

典型部署约束：
- **纯本地直出**：不依赖远程中继服务器，全部连接从本地 WAN 口直接出网。
- **半双工无线瓶颈（可选场景）**：若 WAN 侧经 5 GHz Wi-Fi STA 桥接接入校园 AP，上行突发与下行吞吐共享半双工空口，持续满载易触发无线网卡 TX DMA 环挂死（`tx_hang_reset`）。
- **客户端本机 TUN 吞 ICMP**：若局域网终端开启本地虚拟网卡（TUN），网关直接返回的 ICMP `port-unreachable` 常被客户端吞掉，导致 QUIC 退化为 3–15 s 连接黑洞。

---

## 2. 多维 DPI 检测面与实测现象

### 2.1 雨滴科技（Raindrop）代理行为关联检测

| 维度 | 实测机理与表现 |
| --- | --- |
| 关联判定模型 | 结合多终端出口指纹异构度与流特征相关性（对应公开专利族 CN119544267A 一类的代理/NAT 行为比值判定），识别单出口后隐藏多台异构终端 |
| 常见误触发场景 | ① 普通路由 NAT 后同时暴露多操作系统 TTL / IPID / TCP 选项 / HTTP UA；② 仅改 TTL 或仅改 UA 而不统一 IPID / TCP Timestamp / SYN Window；③ 异常突发建链与残留代理头 |
| 处置表现 | 弹出“代理行为监测”提示或阻断会话，要求重新认证或重新获取 DHCP 租约 |

### 2.2 传输层与应用层五维指纹及限速策略

| # | 检测/策略层 | 实测现象 | 对业务的影响 |
| --- | --- | --- | --- |
| 1 | **L3/L4 协议栈指纹** | NAT 后多终端呈现混杂 TTL（48/56/64/118/128）、按主机独立递增的 IPv4 IPID、差异化 TCP SYN 初始窗口与 TCP Timestamp 时钟偏移 | 暴露多主机 NAT 聚合特征 |
| 2 | **L7 HTTP 指纹** | `User-Agent`、`Sec-CH-UA*` Client Hints 同时混杂多操作系统，或携带 `Via` / `X-Forwarded-For` / `X-Real-IP` 代理头 | 暴露代理或共享出口特征 |
| 3 | **UDP/QUIC 单流限速** | 单条 UDP 流约 3.8 MB 突发令牌桶 + 约 2.5 Mbps 持续限速；小文件快速通过诱导客户端锁定 HTTP/3，大文件（≥4 MB）1 s 后撞墙超时；同目标 TCP 实测可达 95–234 Mbps | 大图上传与大对象下载严重卡顿甚至超时 |
| 4 | **明文 HTTP 探测注入** | 明文 HTTP 下行偶发 `http://1.1.1.x` 门户探测/重定向注入 | 触发异常跳转或探测回连 |
| 5 | **高并发与大流量误伤** | 大规模并发 SYN 或长时高占空比上行易触发异常流控或撑爆半双工桥接缓冲 | 交互业务延迟飙升或无线断流 |

### 2.3 配套发现的内核与链路级故障

| # | 现象 | 根因与证据 |
| --- | --- | --- |
| 1 | WAN 连接 MSS 坍缩至 512/536 B | `net.ipv4.tcp_mtu_probing=1` 将无线偶发重传误判为 PMTU 黑洞 |
| 2 | TLS 首飞黑洞（长达十余分钟挂死） | 大尺寸 ClientHello（含后量子扩展等）被中间盒静默丢弃，内核 `tcpi_bytes_acked <= 1` 持续退避 |
| 3 | TPROXY 提前回 SYN-ACK 掩盖死节点 | 跨网不可达 CDN 节点无法立刻返回 RST，导致客户端白等超时而不切健康备选 IP |
| 4 | 无线桥接芯片 `tx_hang_reset` 断流 8–11.5 s | 上游 `mt76x2e` 在持续超空口排空速率灌入 ≥4 s 后 TX DMA 环溢出复位 |

---

## 3. 六层网关侧应对架构

### 3.1 第一层：本地透明截获与物理防漏（`nftables`）
- LAN→WAN TCP 流量通过 `nftables` `tproxy ip to :1083` 单跳进入 `dpi-shaper`。
- 针对性 QUIC 目标端口（UDP 80/443/8443 与媒体端口长头部包）通过 `tproxy ip to :1084` 送入 QUIC Version Negotiation 响应器，并支持按源地址集合豁免特定主机。
- `forward` 链对未经代理直漏的 `LAN→WAN` 原始流量默认 `DROP` 并计数（`LAN-WAN-LEAK` 恒为 0）。

### 3.2 第二层：L3/L4 协议栈统一（TCX eBPF + nftables 双保险）
- 在 WAN 出口挂载 4 个 TCX eBPF 程序（`set_ip_ttl`、`set_ip_id_zero`、`set_tcp_syn_window`、`clear_tcp_syn_ts`），由 `nftables` `ttl_post` 链兜底 TTL=64。
- 关闭 WAN 网卡 TSO/GSO 并将 `gso_max_segs=1`、`gso_max_size=1500`，防止硬件分段复制出非零递增 IPID。
- 在 WAN 出口屏蔽意外泄漏的 IPv6 流量，并通过 `CAKE wash` 在出线前将内部 DSCP 清零为 `0x00`。

### 3.3 第三层：L7 归一化、保真与首飞黑洞自愈（`dpi-shaper`）
- **UA 与 Header 归一化**：将普通明文 HTTP 请求统一为单一桌面 Chromium UA（`Chrome/131.0.0.0`），剥离 `Sec-CH-UA*`、`Via`、`X-Forwarded-For` 等头，并清理头值中的局域网私网 IP 文本。
- **签名上传保真**：对携带对象存储签名参数（`q-sign-algorithm=`、`x-cos-*`、`x-oss-*`、`x-amz-*`、`q-header-list=` 包含 `user-agent` 或 `rkey=`）及微信 `MicroMessenger Client` 流量保持原样透传，避免签名失效引起 403 重试风暴。
- **TLS 首飞黑洞自愈**：常规连接零延迟直发 ClientHello；若 1,100 ms 内无回包且 `TCP_INFO` 显示 `tcpi_bytes_acked <= 1`，自动重拨并将首条 ClientHello 拆分为两条合规 TLS Record 重发。
- **死节点内核快 RST**：异步维护 `nftables` `@dead_wan_ep` / `@dead_wan_ip` 短期超时集合，使已确认失效的非交互节点在进入 TPROXY 前 `<0.2ms` 直回 RST。
- **按角色建链令牌与 SYN 竞速**：可选通过 `BACKGROUND_CLIENT_CIDRS` 隔离后台批量客户端的非 Web 端口建链速率，同时为交互连接提供令牌桶与丢包补发（hedged SYN）。

### 3.4 第四层：RFC 9000 / gQUIC Version Negotiation 秒退（`:1084`）
- 收到 QUIC Long Header 初始包后，`dpi-shaper` 通过 `IP_TRANSPARENT` 伪造原目标地址立即回送 RFC 9000（或 gQUIC `Q999`）Version Negotiation 包。
- 全程在 UDP 层完成，不依赖易被终端 TUN 吞掉的 ICMP，使应用在 `<2ms` 内回退至 TCP/TLS 并获得完整带宽。

### 3.5 第五层：半双工自适应 CAKE SQM
- WAN 出口部署 `CAKE diffserv3 flows nonat wash ack-filter rtt 50ms`，IFB 入口部署 `CAKE diffserv4 dual-dsthost nat nowash ingress`。
- `dpi-shaper` 每 150 ms 采样 WAN `rx_bytes` / `tx_bytes`，基于 18 MB 漏桶突发债与并发下行速率在 `85 / 54 / 38 / 24 Mbit` 四档间无损平滑切换，兼顾单图秒传与长时双向压测不触发无线桥接挂死。

### 3.6 第六层：自动化巡检与验收
- `scripts/router-verify.sh` 提供只读全链路体检（网卡、路由规则、4 个 TCX eBPF 程序、CAKE 队列、TSO/GSO、systemd 服务、监听端口、nftables 链、DNS/HTTP/HTTPS 连通性与 `/stats` 接口）。
- `scripts/acceptance_monitor.py` 支持长时周期性探测（DNS、HTTP 204、HTTPS、门户关键词、出口指纹抓包与吞吐抽样）。

---

## 4. 方案对照

| 常见简化方案 | 典型缺陷 | 本项目对应改进 |
| --- | --- | --- |
| 仅 NAT + 修改 TTL + UA 重写 | IPID 递增序列、TCP SYN Window、Timestamp 偏移与 Client Hints 仍暴露多机 | L3/L4（eBPF + nftables）与 L7（UA + Client Hints + 私网清理）全栈统一 |
| 静默丢弃或 ICMP 拒绝 QUIC | 终端本机 TUN 吞 ICMP，导致 3–15 s 连接黑洞 | `:1084` RFC 9000 / gQUIC Version Negotiation UDP 秒退 |
| 出口不限速直接灌入无线桥接 | 持续上行引发 `mt76x2e` `tx_hang_reset` 断流 8–11.5 s | 150 ms 漏桶 + 半双工感知自适应 CAKE 控制器 |
| 开启 `tcp_mtu_probing=1` | 无线重传导致 MSS 坍缩至 512 B | 显式关闭 `tcp_mtu_probing`，保持稳定 MSS clamp |

---

> 合规声明：个人网络工程研究与学习用途，请遵守当地网络规范。
