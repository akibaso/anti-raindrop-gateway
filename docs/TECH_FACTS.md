# 技术事实与架构说明（TECH_FACTS）

> 个人网络工程研究与学习用途，请遵守当地网络规范

---

## 1. 背景与匿名化定位

`anti-raindrop-gateway`（模块路径 `github.com/akibaso/anti-raindrop-gateway`，AGPL-3.0 许可）是一套面向 Linux 路由网关的开源流量整形与协议栈特征归一化参考实现。其设计源于**武汉某高校校园网**在**雨滴科技（Raindrop）DPI**与校园网多维审计环境下的实测研究，目标是在**纯本地直出（无远程中继服务器）**的前提下，解决多终端共享出口时的协议栈指纹异构、QUIC 大文件限速黑洞、TLS 首飞黑洞以及半双工无线桥接挂死等工程问题。

本仓库已对所有个人环境信息完成全量脱敏与参数化（不包含任何真实公网/校网 IP、个人主机角色、真实无线 SSID、MAC 地址、密钥或个人代理配置）。

---

## 2. 雨滴 DPI 多维检测面与实证机理

基于实机抓包、`nftables` 计数、内核 `TCP_INFO` 与端到端压测，校园网审计链路主要呈现以下七类检测面与瓶颈：

| 维度 | 实证特征与机理 | 工程后果 | 对应治理层 |
| --- | --- | --- | --- |
| **TTL / Hop-Limit** | NAT 后多终端默认 TTL 混杂（48/56/64/118/128） | 暴露多主机共享出口 | TCX eBPF `set_ip_ttl` + `nftables` `ttl_post` 统一为 `64` |
| **IPv4 IPID** | 各终端按独立计数器递增；硬件 TSO/GSO 分段会复制非零尾部 IPID | 可按线性序列聚类主机数量 | 关闭 TSO/GSO + `gso_max_segs=1` + TCX eBPF `set_ip_id_zero` |
| **TCP Window / Options / TS** | SYN 初始窗口大小与 TCP Timestamp 时钟偏移随设备各异 | 被动 OS 指纹识别与时间斜率聚类 | TCX eBPF `set_tcp_syn_window` + `clear_tcp_syn_ts` + `nftables` MSS clamp |
| **HTTP UA 与头指纹** | 多终端 `User-Agent` / `Sec-CH-UA*` 混杂；残留 `Via` / `X-Forwarded-For` / 私网 IP | 暴露代理或跨 OS 聚合 | `dpi-shaper` 统一重写为 `Chrome/131.0.0.0` 并剥离代理/ClientHints 头；签名上传原样保真 |
| **QUIC / UDP 单流限速** | UDP 单流约 3.8 MB 突发桶 + 2.5 Mbps 限速；终端 TUN 吞 ICMP 导致静默丢包黑洞 | 大图上传 10 s+ 超时，同目标 TCP 却可达 100+ Mbps | `nftables` TPROXY `:1084` + `dpi-shaper` RFC 9000 / gQUIC Version Negotiation `<0.5ms` 秒退 |
| **IPv6 SLAAC / NDP / 双栈泄漏** | 终端通过 IPv6 绕过 IPv4 策略或发出未归一化前缀 | 产生侧信道指纹与策略绕过 | `nftables` `lan_private` / `wan_out` / `forward` 拦截 WAN 侧 IPv6 泄漏并保护 LAN SLAAC/NDP |
| **突发流、首飞黑洞与半双工拥塞** | 大 ClientHello 偶发 `tcpi_bytes_acked<=1` 挂死；半双工 5 GHz STA 持续满载引发 `tx_hang_reset` | 连接长时间卡死或无线复位断流 8–11.5 s | 1,100 ms TLS Record 拆分自愈 + 150 ms 自适应 CAKE（`85/54/38/24 Mbit`）+ 建链令牌桶 |

---

## 3. 多层网关架构总览

```text
LAN Clients (192.168.100.0/24)
   │
   ├── TCP (非私网/非直连) ──► nftables TPROXY (:1083) ──► dpi-shaper
   │                                                          ├─ HTTP UA 归一化 / 代理头剥离 / 签名上传保真
   │                                                          ├─ 明文 1.1.1.x 门户注入中和 (dpi_inject_blocked)
   │                                                          ├─ TLS 首飞零延迟直发 + 1100ms 黑洞 Record 拆分自愈
   │                                                          ├─ 二进制首包微切片 + 死节点 @dead_wan_ep 快 RST
   │                                                          └─ 建链令牌桶 / SYN 竞速 / 背景客户端分流
   │
   ├── QUIC (UDP 80/443/8443, 14000-14005 长头) ──► nftables TPROXY (:1084) ──► dpi-shaper VN 秒退
   │
   ├── LAN→WAN 未截获直漏 ──► nftables forward DROP (LAN-WAN-LEAK 计数监控)
   │
   └── WAN 出站 (SO_MARK 0x1ed8) ──► CAKE Egress (diffserv3 wash) ──► UA3F TCX eBPF (4/4) ──► WAN_IF
       WAN 入站 ──► ifb0 CAKE Ingress (diffserv4 dual-dsthost)
```

关键代码与配置映射：
- `cmd/dpi-shaper/main.go`：极简入口，调用 `shaper.Run()`。
- `internal/shaper/production.go`：核心数据面实现（SOCKS5 + TPROXY TCP + QUIC VN UDP + HTTP/TLS/Binary 整形 + 死节点追踪 + 自适应 CAKE + `/stats` 与 `/diag` 诊断接口）。
- `internal/shaper/shaper_test.go`：无需 root / `CAP_NET_ADMIN` 的单元测试与 `127.0.0.1:0` 回环 TCP/UDP 集成测试。
- `nftables/gateway.nft.tmpl` & `nftables/gateway.nft`：完整生产级 `inet gw_filter` / `ip gw_nat` / `ip gw_mangle` 规则集模板与默认渲染输出。
- `configs/ua3f-ebpf.yaml`：WAN 出口 eBPF L3/L4 归一化配置（含统一 `Chrome/131.0.0.0` UA）。
- `systemd/*.service`：`dpi-shaper.service`、`ingress-cake.service`、`ua3f.service` 三个服务单元，均支持加载 `/etc/anti-raindrop-gateway/gateway.env`。

---

## 4. 完整配置项与 CLI 参数表

### 4.1 环境变量配置（`configs/gateway.env.example`）

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `WAN_IF` / `LAN_IF` | `eth0` / `br-lan` | 网关 WAN 与 LAN 接口名 |
| `LAN_ADDR` | `192.168.100.1` | 网关 LAN 口 IPv4 地址 |
| `LAN4_CIDR` / `LAN6_CIDR` | `192.168.100.0/24` / `2001:db8:100::/64` | LAN IPv4 / IPv6 网段（同时驱动 nftables 与私网 IP 清洗） |
| `UPSTREAM_DNS` | `192.0.2.53` | 巡检与直连验证用上游 DNS（示例采用 RFC 5737） |
| `WIFI_SSID` | `CAMPUS-WIFI-EXAMPLE` | 无线桥接看门狗与验收脚本参数化 SSID |
| `SHAPER_LISTEN` / `TPROXY_PORT` / `QUIC_REJECT_PORT` / `METRICS_LISTEN` | `127.0.0.1:1082` / `1083` / `1084` / `127.0.0.1:9092` | SOCKS5、TCP TPROXY、QUIC VN 与诊断监听端口 |
| `TPROXY_MARK` / `OUT_MARK` (`OUT_MARK_HEX`) / `VOICE_MARK` / `BYPASS_MARK` | `0x00000440` / `7896` (`0x00001ed8`) / `0x00001ed9` / `0x00000400` | 策略路由与出站防回环 fwmark |
| `CAKE_EGRESS_BW` / `CAKE_INGRESS_BW` / `CAKE_RTT` | `85Mbit` / `180Mbit` / `50ms` | 初始 CAKE 带宽与目标 RTT |
| `WAN_MSS` | `1400` | TCP SYN MSS clamp 上限 |
| `BACKGROUND_CLIENT_CIDRS` | 空（可选） | 逗号分隔的后台大流客户端 CIDR，非 Web 端口走独立令牌桶与 CS1 Bulk 队列 |
| `PORTAL_HOST` / `PORTAL_URL` / `VERIFY_HTTPS_URL` | 空 / 空 / `https://www.bilibili.com/` | 可选校园网门户探测与 HTTPS 连通性目标 |

### 4.2 `dpi-shaper` CLI 参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-listen` | `127.0.0.1:1082` | SOCKS5 监听地址 |
| `-tproxy` | `:1083` | 透明 TCP TPROXY 监听地址（空串禁用） |
| `-quic-reject` | `:1084` | QUIC Version Negotiation UDP TPROXY 监听地址 |
| `-stats` | `127.0.0.1:9092` | 本地 HTTP `/stats` 与 `/diag` 诊断监听地址 |
| `-mark` | `7896` | 出站 socket `SO_MARK`（设为 `0` 时跳过 `SO_MARK`，便于非 root 测试） |
| `-ua` | Windows `Chrome/131.0.0.0` | 明文 HTTP 统一重写 `User-Agent` |
| `-slice-delay` | `150µs` | 二进制首包微切片间隔 |
| `-cake-if` | `eth0` | 自适应半双工 CAKE 控制器监控的 WAN 接口（空串禁用） |

---

## 5. 验证与验收流程及脱敏代表性指标

### 5.1 开发机离线门禁（`Makefile`）

```bash
make vet            # Go 静态检查
make test           # go test -race -cover -count=1 ./...（单元测试 + 回环 TCP/UDP 集成测试）
make build          # 构建 bin/dpi-shaper
make check-scripts  # bash -n 校验全部 shell 脚本，py_compile 校验全部 Python 脚本
make render-nft     # 渲染 nftables/gateway.nft 并校验占位符、大括号平衡与全量 IPv4/IPv6 CIDR
make check-sanitize # 脱敏门禁：扫描隐私/校名/个人主机/非法 IP 泄漏
```

### 5.2 目标 Linux 网关实机校验

1. 复制 `configs/gateway.env.example` 至 `/etc/anti-raindrop-gateway/gateway.env` 并填入实际网卡、网段与 DNS。
2. 执行 `scripts/render-nft.sh` 生成 `nftables/gateway.nft`，并在目标路由器上执行 **`nft -c -f /etc/nftables.conf`** 做内核语法与规则集预检，确认无误后再 `nft -f` 加载。
3. 执行 `scripts/router-direct-routes.sh` 与 `scripts/router-lan-ensure.sh` 初始化策略路由、TSO/GSO 关闭与 CAKE 队列。
4. 运行 `scripts/router-verify.sh` 做全项只读健康巡检。
5. 需要长时稳定性验证时，可运行 `scripts/acceptance_monitor.py --gateway-ip <LAN_ADDR> --ssid <WIFI_SSID> --duration 7200`。

### 5.3 脱敏代表性实测指标（详见 `docs/acceptance-report.md`）

- 连续三轮 2 小时（7,211 s / 7,213 s / 7,246 s）多终端运行均录得 **0 告警 / 0 踢线 / `LAN-WAN-LEAK=0`**。
- 下行吞吐抽样均值 **131.97–151 Mbps**、峰值 **161.48 Mbps**；16 MB `h3=ON` 大图上传由优化前 10.6–12.9 s 超时降至 **1.25 s（102.5 Mbps）**。
- ~400 MB 全双工混合压测下上游 `mt76x2e` `tx_hang_reset` 保持零增量。

---

## 6. 运维前提、内核/网卡 Offload 注意事项与已知限制

1. **Linux 内核要求**：建议 Linux 6.6+（支持 TCX eBPF 挂载、`nf_tproxy_ipv4`、`sch_cake`、`ifb` 与 `TCP_INFO`）。
2. **必须关闭 WAN TSO/GSO**：`ethtool -K <WAN_IF> tso off gso off` 且 `ip link set dev <WAN_IF> gso_max_segs 1 gso_max_size 1500`，否则 NIC 分段会在 eBPF 之后生成非零 IPID 序列。
3. **关闭 PMTU 黑洞探测**：设置 `net.ipv4.tcp_mtu_probing=0`，避免无线偶发重传导致 WAN 连接 MSS 坍缩至 512 B。
4. **实机 `nft -c -f` 限制**：若构建/CI 主机未安装 `nft` 二进制，`scripts/render-nft.sh` 仅能完成占位符完整性、花括号平衡、关键链存在性与 Python `ipaddress` 全量 CIDR 校验；**正式启用前必须在目标 Linux 路由器上执行 `nft -c -f` 实机校验**。
5. **非特权能力边界**：`dpi-shaper` 的 `IP_TRANSPARENT` TPROXY、伪造源地址 QUIC VN 与 `SO_MARK` 需在目标网关以 `CAP_NET_ADMIN` / `CAP_NET_RAW`（如 systemd 服务）运行；开发机上的单元测试与回环集成测试全程在非 root 环境运行。

---

## 7. 合规声明

个人网络工程研究与学习用途，请遵守当地网络规范
