# anti-raindrop-gateway

面向校园网与企业网旁路 DPI / 共享代理检测设备（典型如**雨滴科技 / Raindrop** 多维代理行为检测体系，参考公开专利 `CN119544267A`）的 Linux 透明网关数据面实现。在 **CUG** 等高校宿舍 8–10 台混合 OS（Windows / macOS / Linux / iOS / Android）并发接入场景完成多轮 2 小时连续压测。

> 关键词：雨滴科技 · Raindrop DPI · CUG 校园网网关 · Linux nftables TPROXY · TCX eBPF · QUIC Version Negotiation · CAKE SQM

## 1. 对抗目标与数据面边界

旁路检测探针通常按五层特征关联终端与共享网关：L3（IPv4 TTL 跳数差、IPID 递增序列聚类、IPv6 SLAAC 多宿主）、L4（TCP Timestamp 时钟偏斜、SYN Initial Window 指纹）、L7 明文（`User-Agent` / `Sec-CH-UA` / 代理转发头 / 内网 IP 泄漏）、以及出口链路策略（校园网 UDP 抗 PCDN 令牌桶限速导致 QUIC/HTTP3 大上传卡死、半双工无线桥接缓冲区膨胀触发驱动 `tx_hang`）。

本仓库在 Linux 网关上通过 **nftables TPROXY + 用户态零延迟整形器 (`dpi-shaper`) + 内核 TCX eBPF (`ua3f`) + 双向 CAKE SQM** 切分处理边界：

```text
LAN 终端 (Windows / macOS / Linux / iOS / Android)
  │
  ▼
nftables table inet router (chain prerouting)
  ├── IPv6 流量 ──────────────────────────────────────────────► drop (WAN 同步 disable_ipv6=1)
  ├── @lan_bypass / @wan_subnet / @direct_bypass_ports ───────► 常规路由直通 (DNS/NTP/DoT/WireGuard/STUN)
  ├── TCP 命中 @dead_wan_ip 或 @dead_wan_ep ──────────────────► reject with tcp reset (毫秒级熔断)
  ├── 其余 LAN→WAN TCP ──► mark 0x440 ──► TPROXY 127.0.0.1:1083 ──► dpi-shaper TCP 终结与重建
  ├── LAN→WAN UDP 443/8443/80/8080 ─► mark 0x440 ─► TPROXY :1084 ──► QUIC VN 伪造回包 (<0.5ms 回退 TCP)
  └── 其余 LAN→WAN UDP ───────────────────────────────────────► forward + postrouting masquerade
                                                                      │
  ┌── ip rule pref 91: fwmark 0x440  lookup 142 (local 0.0.0.0/0 dev lo + LAN4_CIDR dev LAN)
  └── ip rule pref 92: fwmark 0x1ed8 lookup main (dpi-shaper 出向 socket SO_MARK=7896, 防回环)
                                                                      │
                                                                      ▼
WAN 出口 (ethtool 关闭 TSO/GSO/GRO, tcp_timestamps=0, ip_no_pmtu_disc=1)
  ├── TCX eBPF egress (ua3f): set_ip_ttl(64) / set_ip_id_zero / set_tcp_syn_window(65535) / clear_tcp_syn_ts
  ├── Egress CAKE (eth0): 85 / 54 / 38 / 24 Mbit 动态四档 (diffserv3 flows nonat wash ack-filter rtt 50ms)
  └── Ingress CAKE (ifb0): u32 mirred 重定向, 180Mbit diffserv4 dual-dsthost nat ingress rtt 50ms
```

**分层逻辑**：TCP 流量在用户态终结后由网关本机协议栈以 `SO_MARK=0x1ed8` 重新发起出向连接，所有下游终端的 TCP 流天然统一为单一 Linux 协议栈行为（ISN 生成器、MSS、拥塞控制、无 Timestamp）；非 TCP 流量（UDP/ICMP）及最终出网报文统一经 WAN 侧 4 个 TCX eBPF 钩子归一化。`nftables` `forward` 链保留 `lan_wan_tcp_leak` 计数器，用于实时核验 LAN 到 WAN 的 TCP 转发泄漏是否为 0。

---

## 2. 源码级处理机制

### 2.1 L3/L4 报文归一化（TCX eBPF + 内核参数）

配置文件：[configs/ua3f-ebpf.yaml](configs/ua3f-ebpf.yaml)、[scripts/router-direct-routes.sh](scripts/router-direct-routes.sh)

- `ua3f` 运行于 `DIRECT` 模式（关闭用户态代理和 HTTP 改写），仅挂载 4 个 WAN 出口 TCX eBPF 程序（`bpftool net show dev <WAN>` 可验证）：
  - `set_ip_ttl`：所有 IPv4 出口包 TTL 固定为 `64`
  - `set_ip_id_zero`：IPv4 Identification 归零，消除多主机线性 IPID 聚类
  - `set_tcp_syn_window`：TCP SYN 初始窗口统一写为 `65535`
  - `clear_tcp_syn_ts`：清除 TCP SYN 中的 Timestamp 选项
- 网卡硬件卸载关闭：`ethtool -K <WAN> tso off gso off gro off`。开启 TSO/GSO 时，内核向 NIC 提交聚合 skb，硬件二次分段会重写递增 IPID，导致 `set_ip_id_zero` 失效。
- 内核 sysctl：
  - `net.ipv4.tcp_timestamps=0`（全局关闭 TCP 时间戳，阻断时钟偏斜指纹）
  - `net.ipv4.ip_no_pmtu_disc=1`（消除不同终端 DF 位与 PMTU 探测差异）
  - `net.ipv6.conf.<WAN>.disable_ipv6=1`、`accept_ra=0`、`autoconf=0`（配合 nftables 丢弃规则消除 IPv6 旁路泄漏）

### 2.2 TCP TPROXY 终结、对冲拨号与坏端点熔断

源码：[internal/shaper/production.go](internal/shaper/production.go)

- **透明接管与快速失败**：`:1083` 监听套接字启用 `IP_TRANSPARENT`（`setsockopt` 19），通过 `client.LocalAddr()` 取原始目标 IPv4:Port。出向拨号失败时对客户端 socket 调用 `SetLinger(0)` 强制发送 TCP RST 而非 FIN，使客户端 Happy Eyeballs 与微信/QQ Mars ComplexConnect 立刻切换候选地址，不把 EOF 误判为可重试短连接。
- **出向 Socket 参数**：统一设置 `SO_MARK=7896`（`0x1ed8`）、`TCP_NODELAY=1`、`TCP_USER_TIMEOUT=15000` ms（防止对端黑洞导致 Linux 默认约 16 分钟 RTO 僵尸连接）、`TCP_SYNCNT=2`（交互媒体端口为 `3`）。
- **端口分级与并发节流**：
  - 交互媒体端口定义（`isInteractiveMediaPort`）：Web 常用端口（`53,80,443,853,8000,8080,8443`）、QQ/NTQQ Highway（`14000`）与微信 C2C 端口（`port >= 3861 && port % 10000 == 3861`）。
  - 同目标突发限速（`paceSameDestBurst`）：按目标 IP 统计 2s 窗口，交互媒体/8203 免限流突发上限 96，其余端口 64；超额按 `4ms * over`（封顶 `32ms`）错峰发送。
  - 双令牌桶：前台建连桶 `fgTokens`（容量 64，6ms 补 1，约 166 conn/s）；命中 `BACKGROUND_CLIENT_CIDRS` 的非 Web 端口走后台桶 `bgSynTokens`（容量 8，45ms 补 1，约 22 conn/s），并设置 `IP_TOS=0x20`（CS1）降级至 CAKE `diffserv3` Bulk 队列。
- **对冲拨号（Hedged SYN）**：`raceSem` 上限 64 且 `len(fgTokens) >= 4` 时生效。交互媒体端口在 `+180ms`、`+450ms` 追加并发 SYN（总超时 2800ms）；其余端口在 `+260ms`、`+600ms` 追加（总超时 1600ms）。首个完成三次握手即 `cancel()` 回收其余 `SYN_SENT`；命中 `ECONNREFUSED` / `ENETUNREACH` / `EHOSTUNREACH` 直接中止。本地 `:1082` SOCKS5 入口解析多条 A 记录时执行 `250ms` IPv4 Happy Eyeballs 竞速。
- **死端点动态回写 nftables**：仅在近 10s 内存在 WAN 成功回包（`lastWANAliveMs`）时激活，避免整网闪断误封；且永不缓存交互媒体端口。触发阈值：
  - 同一 `IP:Port` 连续 `ECONNREFUSED >= 2` → 写入 `@dead_wan_ep`（TTL 20s）
  - 同一非交互 `IP:Port` 连续超时 `>= 3` → 写入 `@dead_wan_ep`（TTL 45s）
  - 同一 IP 累计 `>= 3` 个不同端口且失败 `>= 4` 次 → 写入 `@dead_wan_ip`（TTL 45s）
  - 任意同目标成功回包触发 `markWANGood` 立即从集合摘除。

### 2.3 HTTP 头部清洗与签名豁免

源码：`readAndRewriteHTTPHeader`、`handleHTTPStream`、`writeHeaderAndBuffered`、`copyDownstreamTracked`

- 剥离 25 个代理与客户端指纹头：`Via`、`X-Forwarded-For`、`X-Real-IP`、`Forwarded`、`Proxy-Connection`、`Sec-CH-UA` 系列、`Device-Memory`、`X-Requested-With`、`X-UCBrowser-UA` 等。
- 统一 `User-Agent` 为 `-ua` 指定值（默认 Windows `Chrome/131.0.0.0`），并将非 `Host` 头内出现的 LAN `/24` 网段 IP 替换为 `127.0.0.1`。
- **签名与原生协议豁免**：
  - 含 `MicroMessenger Client` 的微信流量保留原始 UA。
  - `looksLikeTencentUpload`（`POST`/`PUT` 命中 `/snsupload`、`/ftn_handler/`、`/mmtls/`、`/highway`、`q-sign-algorithm=`、`x-cos-*`/`x-oss-*`/`x-amz-*` 或对应上传域名）以及 `hasSignedUserAgent`（URL 含 `rkey=` 或 `q-header-list=`/`x-amz-signedheaders=` 包含 `user-agent`）跳过 UA 改写，避免对象存储或图床返回 `403`。
- **合包与防劫持**：`writeHeaderAndBuffered` 在 `TCP_NODELAY=1` 下将改写后的请求头与已缓冲的首批 body 合并为单次 `Write()`，避免拆分 `POST /mmtls` 触发对端 TGW 约 1.7s 停顿；随后交由 `io.Copy` 走 Linux `splice(2)`。80/8080 端口下行首包若命中认证页劫持特征前缀（`http://1.1.1.*`），替换为 `http://0.0.0.*` 并计入 `dpi_inject_blocked`。

### 2.4 TLS 零延迟直通与首飞黑洞自愈

源码：`relayShaped`、`tcpBytesAcked`、`splitTLSFirstRecord`

- 常规 TLS 流量零切分延迟：完整首包 `ClientHello` 直接透传，正常 6–60ms 收到 `ServerHello` 后立即进入 `io.Copy`。
- 首飞黑洞自愈：发送首包后监控最多 `1100ms`；若期间下游字节数为 0，调用 `getsockopt(SOL_TCP, TCP_INFO)` 读取偏移 `120` 字节处的 `tcpi_bytes_acked`。当 `tcpi_bytes_acked <= 1`（典型表现：后量子大 `ClientHello` 首包被中间盒静默丢弃），立即对旧连接 `SetLinger(0)` 关闭并重拨 WAN，调用 `splitTLSFirstRecord` 将长度 `> 240B` 的首条 TLS Record 拆分为 `160B` + 剩余长度两条合法 Record，间隔 `-slice-delay`（默认 `150µs`）重发并计入 `first_flight_rescued`。

### 2.5 QUIC 亚毫秒版本协商回退（UDP `:1084`）

源码：`startQUICRejectListener`、`buildQUICVersionNegotiation`、`sendSpoofedUDP`

- **问题根因**：校园网出口普遍对大流量 UDP 施加低突发限速（实测约 3.8 MB 突发 / 2.5 Mbps 持续，针对 PCDN 流量），导致浏览器 HTTP/3 与 App TQUIC 大图/视频上传在 10–13s 后超时。仅靠 `nftables reject` 发回 ICMP Port Unreachable 在终端挂有虚拟 TUN 接口时常被丢弃。
- **处理路径**：`:1084` 以 `IP_TRANSPARENT` + `IP_RECVORIGDSTADDR`（20）+ `SO_REUSEPORT`（15）启动 2 个 worker 协程。收到 IETF QUIC Long Header（`pkt[0] & 0x80 != 0` 且 `ver != 0`）后，按 RFC 9000 §6.2 / §17.2.1 交换 SCID/DCID，构造 `ver=0x00000000` 且携带保留版本 `0x5a6a7a8a` / `0x6a7a8a9a` 的 Version Negotiation 报文（同时兼容旧版 gQUIC `Q0xx`，回包 `Q999`）；创建临时 `IP_TRANSPARENT` UDP socket 绑定原始目标 `origIP:origPort` 发回客户端。客户端在 `<0.5ms` 内终止 QUIC 并回退至全速 TCP。

### 2.6 半双工无线桥接自适应 CAKE 与上联守护

源码：`computeNextCAKEState`、`applyCAKEBandwidth`、`startAdaptiveCAKEController`、[systemd/ingress-cake.service](systemd/ingress-cake.service)、[scripts/mt76-trelay-watchdog.sh](scripts/mt76-trelay-watchdog.sh)

- 针对 5 GHz VHT40 半双工无线桥接（如 MT7621 + MT76x2E STA，持续排空上限约 55.8 Mbps），`dpi-shaper` 每 `150ms` 读取 `/sys/class/net/<WAN>/statistics/{rx,tx}_bytes`，按 42 Mbps 基线维护上行漏桶突发债，并调用 `tc qdisc change dev <WAN> root cake bandwidth <N>mbit diffserv3 flows nonat wash ack-filter rtt 50ms` 动态切换带宽档位：

| 档位 | 触发条件 | 目的 |
| --- | --- | --- |
| `85 Mbit` | `RX < 28 Mbps` 且突发债 `< 18 MB` | 放行中小文件短突发上传，在无线 TX ring 饱和前完成传输 |
| `54 Mbit` | `RX < 28 Mbps` 且突发债 `>= 18 MB` | 限制持续大上传低于无线排空 ceiling，避免 `tx_hang_reset` |
| `38 Mbit` | `28 <= RX < 70 Mbps`（保持 2 ticks） | 中度并发下载时让出半双工空口与下行 ACK 空间 |
| `24 Mbit` | `RX >= 70 Mbps`（保持 3 ticks） | 重度并发下载保吞吐，消除上行抢占导致的 RTT 尖峰 |

- 下行方向由 `ingress-cake.service` 创建 `ifb0`，经 `u32 mirred` 将 WAN ingress 重定向后挂载 `cake bandwidth 180Mbit diffserv4 dual-dsthost nat ingress rtt 50ms`，保证多终端并发下载公平排队。
- 若上游采用 OpenWrt / ImmortalWrt 5 GHz STA + `trelay` 无线桥接，可部署 [scripts/mt76-trelay-watchdog.sh](scripts/mt76-trelay-watchdog.sh) 巡检 `iw dev` 链路、SSID、RX 停滞与 `dmesg` 中的 `mt76` `tx_hang` / `MCU message timed out` / `DMA reset`，连续 3 次异常先软重启无线，仍失败则重载 `mt76x2e` 内核模块。

---

## 3. 配置参数与 CLI 选项

### 3.1 环境配置（`configs/gateway.env.example` → `/etc/anti-raindrop-gateway/gateway.env`）

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `WAN_IF` / `LAN_IF` | `eth0` / `br-lan` | 网关上联与内网网桥接口名 |
| `LAN_ADDR` / `LAN4_CIDR` | `192.168.100.1` / `192.168.100.0/24` | LAN 网关地址与子网，同时用于内网 IP 头脱敏 |
| `TPROXY_MARK` | `0x00000440` | nftables 标记给表 142 的 TPROXY fwmark |
| `OUT_MARK` / `OUT_MARK_HEX` | `7896` / `0x00001ed8` | `dpi-shaper` 出向 socket 的 `SO_MARK`，走 `pref 92 lookup main` |
| `SHAPER_LISTEN` | `127.0.0.1:1082` | 本地 SOCKS5 监听地址 |
| `TPROXY_LISTEN` | `0.0.0.0:1083` | TCP TPROXY 监听地址 |
| `QUIC_REJECT_LISTEN` | `0.0.0.0:1084` | UDP QUIC VN 监听地址 |
| `METRICS_LISTEN` | `127.0.0.1:9092` | `/stats` 与 `/diag` 只读 HTTP 监听地址 |
| `CAKE_EGRESS_BW` / `CAKE_INGRESS_BW` | `85Mbit` / `180Mbit` | 初始上行与 `ifb0` 下行 CAKE 带宽 |
| `CAKE_RTT` | `50ms` | CAKE RTT 目标参数 |
| `BACKGROUND_CLIENT_CIDRS` | 留空 | 逗号分隔 CIDR/IP，命中后非 Web 端口走后台令牌桶并标记 CS1 (`IP_TOS=0x20`) |

### 3.2 `dpi-shaper` 命令行参数

```text
-listen      127.0.0.1:1082   本地 SOCKS5 入口
-tproxy      0.0.0.0:1083     TCP TPROXY 入口 (IP_TRANSPARENT)
-quic-reject 0.0.0.0:1084     UDP QUIC VN 入口 (IP_TRANSPARENT + IP_RECVORIGDSTADDR)
-cake-if     eth0             自适应 CAKE 目标接口，留空则禁用动态调速
-stats       127.0.0.1:9092   JSON 指标与诊断接口
-mark        7896             出向连接 SO_MARK (0x1ed8)
-ua          "Mozilla/5.0 ... Chrome/131.0.0.0 Safari/537.36"
-slice-delay 150µs            TLS 首飞黑洞自愈拆分后的第二片写入间隔
```

---

## 4. 环境要求、编译与部署

### 4.1 依赖

- **内核**：Linux 6.6+（`ua3f` TCX eBPF 挂载所需；纯 nftables TPROXY + CAKE 为 5.15+），需具备 `nft_tproxy`、`sch_cake`、`ifb`、`act_mirred` 模块。
- **工具链**：Go 1.21+（`go.mod` 声明 `go 1.21`，纯标准库零第三方依赖）、`nftables`、`iproute2`、`ethtool`、`bpftool`。
- **TCX eBPF 代理**：[UA3F](https://github.com/SunBK201/UA3F) 二进制安装至 `/usr/local/bin/ua3f`。

### 4.2 编译与安装

```bash
# 1. 静态编译并运行非 root 单元测试（含本地回环 TCP/UDP 集成测试）
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o build/dpi-shaper ./cmd/dpi-shaper
go test -v ./internal/shaper/...

# 2. 准备配置文件与 nftables 规则集
cp configs/gateway.env.example configs/gateway.env
# 按实际网卡与子网修改 configs/gateway.env
./scripts/render-nft.sh

sudo install -d /etc/anti-raindrop-gateway /etc/ua3f
sudo install -m 0755 build/dpi-shaper /usr/local/bin/dpi-shaper
sudo install -m 0644 configs/gateway.env /etc/anti-raindrop-gateway/gateway.env
sudo install -m 0644 nftables/gateway.nft /etc/anti-raindrop-gateway/gateway.nft
sudo install -m 0644 configs/ua3f-ebpf.yaml /etc/ua3f/config.yaml
# 若 WAN 接口非 eth0，同步修改 /etc/ua3f/config.yaml 中的 net-interface 字段

# 3. 写入内核参数、关闭硬件卸载、应用策略路由与 nftables
sudo bash scripts/router-direct-routes.sh

# 4. 安装并启动 systemd 服务
sudo install -m 0644 systemd/dpi-shaper.service systemd/ua3f.service systemd/ingress-cake.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now dpi-shaper ua3f ingress-cake
```

### 4.3 自愈守护与紧急回滚

每分钟状态自愈（检测 LAN IP、WAN IPv6/TSO、策略路由表 142、nftables 表、CAKE 队列、3 个 systemd 服务及 4 个 TCX eBPF 程序）：

```bash
# /etc/cron.d/anti-raindrop-gateway
* * * * * root /usr/local/sbin/router-lan-ensure.sh >/dev/null 2>&1
```

紧急一键回滚（支持 `--dry-run` 预演，清理服务、`table inet router`、策略路由 91/92 与表 142、CAKE 队列并恢复 TSO/GSO/GRO 与 `tcp_timestamps=1`）：

```bash
python3 scripts/gateway-rollback.py --dry-run
sudo python3 scripts/gateway-rollback.py
```

---

## 5. 验证、抓包审计与观测

### 5.1 运行态体检与 `/stats` 指标

```bash
sudo bash scripts/router-verify.sh
curl -s http://127.0.0.1:9092/stats | jq .
curl -s http://127.0.0.1:9092/diag | jq '{slow: (.slow_or_err|length), uploads: (.uploads|length)}'
```

`/stats` 关键字段：`total_conns`、`active_conns`、`http_requests_rewrote`、`headers_stripped`、`private_ip_sanitized`、`wechat_preserved_sliced`、`tencent_upload_preserved`、`quic_packets_intercepted`、`quic_vn_replies_sent`、`first_flight_rescued`、`dead_wan_endpoints_cached`、`race_hedged_sent`、`race_hedged_won`、`cake_current_mbit`、`cake_adjustments`、`bulk_flows_demoted`、`dpi_inject_blocked`。

### 5.2 WAN 侧抓包核验命令

```bash
# 1. 验证 4 个 TCX eBPF 钩子全部挂载
sudo bpftool net show dev eth0

# 2. 抽样抓 WAN 出口 SYN 包：确认全部为 ttl 64、id 0、win 65535、无 TS 选项
sudo tcpdump -ni eth0 -v -c 30 'tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0'

# 3. 核验 WAN 出口零 IPv6 流量
sudo tcpdump -ni eth0 -c 10 'ip6'

# 4. 核验 LAN→WAN TCP 转发泄漏计数器为 0
sudo nft list chain inet router forward | grep lan_wan_tcp_leak

# 5. 客户端发起 2 小时连续稳定性与混合 UA 验收测试
python3 scripts/acceptance_monitor.py --duration 7200
```

---

## 6. 实测数据

以下数据来自 CUG 高校宿舍生产环境（8–10 台混合 OS 终端并发，WAN 经 5 GHz VHT40 半双工无线桥接至校园网出口），完整记录见 [docs/acceptance-report.md](docs/acceptance-report.md)：

### 6.1 三轮 2 小时连续稳定性验收

| 轮次 | 持续时长 | 在线终端 | 告警 / 断网 | `LAN-WAN-TCP-LEAK` | 下载均值 / 峰值 | `mt76x2e` `tx_hang_reset` 增量 |
| --- | --- | --- | --- | --- | --- | --- |
| Round 1 | 7,211 s | 8–10 | 0 / 0 | 0 | 131.97 Mbps / — | 0 |
| Round 2 | 7,213 s | 8–10 | 0 / 0 | 0 | 151.00 Mbps / 161.48 Mbps | 0 |
| Round 3 | 7,246 s | 8–10 | 0 / 0 | 0 | 145.65 Mbps / 159.46 Mbps | 0 |

### 6.2 传输路径优化前后对比与 `/stats` 窗口快照

| 测试项 | 基线表现 | 当前实现 |
| --- | --- | --- |
| 8 MB 文件上传（浏览器 `h3=ON`） | 10.6–12.9 s 超时（受校园网 UDP 限速） | 1.33 s（48.0 Mbps，VN 触发回退 TCP） |
| 16 MB 文件上传（浏览器 `h3=ON`） | 超时失败 | 1.25 s（102.5 Mbps） |
| 10 MB 原始 TLS 上传 | — | 0.36 s（234.2 Mbps） |
| 20 MB 文件下载（`h3=ON`） | — | 1.72–1.85 s（86.5–97.5 Mbps） |

8,374 s 连续运行 `/stats` 实测：`total_conns=37,490`、`bytes_down=1.85 GB`、`bytes_up=634.5 MB`、`quic_packets_intercepted=1,406`、`quic_vn_replies_sent=1,405`、`first_flight_rescued=25`、`dead_wan_endpoints_cached=367`、`race_hedged_sent=682`、`race_hedged_won=162`、`tencent_upload_preserved=96`、`cake_adjustments=438`、`bulk_flows_demoted=6`。

---

## 7. 已知限制与边界

- **内核版本要求**：`ua3f` TCX eBPF 模式强依赖 Linux 6.6+；低于 6.6 的内核无法挂载 `tcx/egress` 程序。
- **单栈 IPv4**：WAN 侧强制禁用并丢弃 IPv6，不适用于需要校园网原生 IPv6 连通性的环境。
- **用户态 TCP 终结开销**：全部 LAN→WAN TCP 流在 `dpi-shaper` 终结，高并发场景需保留充足文件描述符（unit 已配置 `LimitNOFILE=1048576`）与 CPU 余量；上游观测到的连接源地址恒为网关 WAN IP。
- **首飞黑洞自愈范围**：仅作用于首包 `<= 16 KB` 且长度 `> 240 B` 的标准 TLS Record；对自定义加密协议或握手后续阶段的丢包不触发拆分重拨。
- **应用层隔离边界**：本网关仅负责 L3/L4/HTTP/TLS/QUIC 线缆侧特征一致性与队列整形，无法拦截终端软件自身加密通道内主动上报的设备信息。仓库不含任何翻墙/代理客户端实现，仅用于网络工程与透明网关研究测试。

---

## 8. 目录结构与参考文档

```text
anti-raindrop-gateway/
├── cmd/dpi-shaper/main.go             # 入口文件，调用 internal/shaper.Run()
├── internal/shaper/
│   ├── production.go                  # TCP TPROXY / SOCKS5 / HTTP 改写 / TLS 自愈 / QUIC VN / 自适应 CAKE
│   └── shaper_test.go                 # 单元测试与本地回环集成测试
├── configs/
│   ├── gateway.env.example            # 网卡、子网、fwmark、CAKE 与后台限速配置模板
│   └── ua3f-ebpf.yaml                 # UA3F DIRECT 模式 TCX eBPF 配置
├── nftables/
│   ├── gateway.nft.tmpl               # table inet router 规则模板
│   └── gateway.nft                    # 渲染生成的 nftables 规则集
├── systemd/
│   ├── dpi-shaper.service             # 整形器主服务 (LimitNOFILE=1048576)
│   ├── ua3f.service                   # TCX eBPF 服务 (LimitMEMLOCK=infinity)
│   └── ingress-cake.service           # ifb0 下行 CAKE 队列服务
├── scripts/
│   ├── render-nft.sh                  # 根据 gateway.env 渲染 gateway.nft
│   ├── router-direct-routes.sh        # sysctl / ethtool / 策略路由表 142 / nftables / CAKE 初始化
│   ├── router-lan-ensure.sh           # 每分钟自愈巡检脚本
│   ├── router-verify.sh               # 只读运行态体检脚本
│   ├── gateway-rollback.py            # 状态回滚脚本 (支持 --dry-run)
│   ├── mt76-trelay-watchdog.sh        # OpenWrt 5GHz STA + trelay 桥接看门狗
│   ├── acceptance_monitor.py          # 2 小时客户端验收压测与探针监控脚本
│   └── check-sanitize.py              # 公开仓库提交前脱敏扫描脚本
└── docs/
    ├── architecture.md                # 数据路径与状态机详细设计
    ├── acceptance-report.md           # 三轮 2 小时压测验收数据
    ├── dpi-detection-landscape.md     # 旁路防代理检测技术脉络与公开专利分析
    ├── TECH_FACTS.md                  # 运行环境与协议参数事实表
    └── runtime-snapshot.txt           # tc / ethtool / bpftool 实测输出快照
```

License: MIT
