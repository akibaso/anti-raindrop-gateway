# Anti-Raindrop Gateway

武汉某高校校园网（雨滴科技 / Raindrop 防共享环境）下的本地透明网关，用 `nftables` + Go `TPROXY` 整形器 + `CAKE` + `UA3F` TCX eBPF 把局域网多终端流量归一化后送出 WAN。

> 本项目仅用于个人网络工程研究与学习用途，请遵守当地网络规范。代码按 `AGPL-3.0` 开源。

## 为什么不只用 UA3F

本仓库自己也部署了 `ua3f`，但 `configs/ua3f-ebpf.yaml` 里把 `desync`、`block-quic` 和 `mitm` 全关了，只留 4 个 WAN 出口 TCX eBPF hook（`set_ip_ttl`、`set_ip_id_zero`、`set_tcp_syn_window`、`clear_tcp_syn_ts`）。在这条校园网链路上，开 UA3F 的 NFQUEUE `desync` 会触发约 `1.8s` 的 TCP RTO 停顿，全量覆写 `User-Agent` 也会把腾讯云 COS、微信、OSS、S3 这类把 UA 算进签名的上传请求改断。

只做包头和明文 UA 改写解决不了另外几件事。NAT 后挂多系统终端时，IPv6、IPv4 IPID 步长、TCP Timestamp（`tsoffset`）、直出公网的 DNS/NTP 以及进程重启瞬间的原始 TCP 包，仍然会漏出多设备特征。校园网 WAN 对 UDP 有防 PCDN 令牌桶限制（突发约 `3.8 MB` 后压到约 `2.5 Mbps`），放行 QUIC 会掉速，直接 `DROP UDP 443` 客户端又会卡 `10.6-12.9s` 等超时。此外，出口还存在黑洞 CDN IP、首包 TLS `ClientHello` 被吞、多设备并发抖动，以及 OpenWrt `MT76x2E + trelay` 桥接高并发 `tx_hang_reset`。

| 维度 | 单跑 UA3F / 改 TTL | 本方案实现 | 实测结果 |
| :--- | :--- | :--- | :--- |
| 包头与侧信道 | 改 TTL 或单进程 eBPF，重启易漏包，不封 IPv6/Timestamp/DNS/NTP | `ua3f-ebpf.yaml`（4 个 TCX hook）+ `gateway.nft.tmpl`（`ttl_post` 兜底 TTL=64/IPID=0、禁 WAN IPv6、劫持 DNS/NTP、`forward` DROP 原始 TCP）+ 关 `tcp_timestamps` 与 `tso/gso/gro` | 3 轮 2 小时（8-10 设备）`LAN-WAN-TCP-LEAK=0`，零告警零断网 |
| HTTP 改写与吞吐 | 仅改常见端口 UA，开 `desync` 触发 ~1.8s RTO，误改签名上传 | `production.go` 全端口改写 UA/Client-Hints/私网 IP，`looksLikeTencentUpload` / `hasSignedUserAgent` 豁免签名上传，`writeMicroSliced` 后 `flushAndSplice` 切 `splice(2)` | 8,374s 豁免腾讯系上传 `96` 次，下载均值 `131.97-151 Mbps` |
| QUIC 回退 | 放行则在 ~3.8 MB 后限 ~2.5 Mbps，直接 DROP 等超时 >10s | `mark_lan` 将 UDP `80/443/8080/8443` 及 `14000-14005` Long Header TPROXY 给 `startQUICRejectListener`，`<0.5ms` 伪造源地址回 VN 帧 | 8 MB `h3=ON` 上传 `10.6-12.9s` -> `1.33s`（`48.0 Mbps`），16 MB `1.25s`（`102.5 Mbps`），VN `1,405/1,406` |
| 黑洞与首飞丢包 | 无连接层感知 | `dialWANCandidates`（`fgTokens=64`、`raceSem=64`）对冲拨号，`recordWANFail` 写 `@dead_wan_ep`/`@dead_wan_ip`（45s）内核 `0.2ms` 回 RST，`tcpBytesAcked` 触发首飞重拨 | 8,374s 对冲胜出 `162/682`，死节点缓存 `367`，首飞自愈 `25` 次 |
| 队列整形 | 无出向 SQM 与背景流降权 | WAN `CAKE`（`diffserv3 flows nonat wash ack-filter`）+ `startAdaptiveCAKEController`（`85/54/38/24 Mbit`）+ `isBackgroundClient` 降 CS1 | 8,374s 调档 `438` 次，降级背景流 `6` 条，出队 `wash` 清零 DSCP |
| 无线桥接（可选） | `MT76x2E + trelay` 高并发触发 `tx_hang_reset` | `scripts/mt76-trelay-watchdog.sh` 巡检内核日志与链路自动恢复 | 连续 2 小时高并发压测无桥接挂死 |

## 数据路径

```mermaid
flowchart LR
    LAN["LAN 多终端 (8-10 台)"] --> PRE["nftables prerouting (mark_lan / nat_pre)"]

    PRE -->|"UDP 53 / 123"| LOCAL["本机 DNS / NTP 劫持"]
    PRE -->|"UDP 80/443/8080/8443 与 14000-14005 Long Header"| QREJ["dpi-shaper QUIC 监听 (startQUICRejectListener)"]
    QREJ -->|"<0.5ms 伪造源地址回发 Version Negotiation"| LAN

    PRE -->|"命中 @dead_wan_ep / @dead_wan_ip"| RST["内核 0.2ms 回 TCP RST"]
    PRE -->|"全端口 TCP TPROXY (fwmark -> table 142)"| SHAPER["dpi-shaper TCP 主干 (handleTProxyConn)"]
    PRE -->|"未整形 LAN->WAN 原始 TCP"| DROP["forward / udp_guard DROP (LEAK=0)"]

    SHAPER -->|"HTTP 改写 / 签名豁免 / 微切片 / 对冲拨号 -> splice(2)"| OUT["SO_MARK 出 main 路由表"]
    OUT --> POST["nftables ttl_post (TTL=64 / IPID=0 / MSS 钳制 / 禁 IPv6)"]
    POST --> CAKE["WAN CAKE (85/54/38/24 Mbit 自适应 + wash)"]
    CAKE --> EBPF["WAN TCX eBPF (UA3F 4 Hook)"]
    EBPF --> WAN["校园网 WAN"]
```

两条实现约束：
- `nftables/gateway.nft.tmpl` 的 `ttl_post` 不使用 `ip frag-off set 0x4000`。覆写整个 16 位 `frag-off` 会清零分片 UDP 报文的 MF 位与片偏移，导致大 UDP 分片重组失败。
- `mark_lan` 对 `UDP 14000-14005` 仅匹配 QUIC Long Header（`@th,64,2 == 3`），避免影响音视频 RTP，并显式放行 `UDP 3478`（STUN）与 `UDP 51820`（WireGuard）。

## 实测数据

验收记录见 `docs/acceptance-report.md` 与 `docs/dpi-detection-landscape.md`：

- 3 轮 2 小时混合流量压测（`7,211s`、`7,213s`、`7,246s`，在线 8-10 台异构设备）：`0` 告警、`0` 断网、`LAN-WAN-TCP-LEAK=0`，下载均值 `131.97-151 Mbps`，峰值 `161.48 Mbps`。
- `h3=ON` 上传：8 MB 由 `10.6-12.9s` 超时降至 `1.33s`（`48.0 Mbps`），16 MB 为 `1.25s`（`102.5 Mbps`）。
- v5 8,374s 连续运行 `/stats`：总连接 `37,490`，QUIC VN `1,405/1,406`，首飞自愈 `25`，死节点缓存 `367`，对冲拨号胜出 `162/682`，腾讯系上传豁免 `96`，CAKE 调档 `438`，背景流降级 `6`。
- 单元测试：`go test -race -cover -count=1 ./...` 11/11 通过，`internal/shaper` 覆盖率 `59.9%`。

## 部署

环境要求：Linux 5.15+（支持 `nftables`、`TPROXY`、`TCX eBPF`、`sch_cake`），Go 1.22+，`iproute2`、`ethtool`、`nftables`，以及支持 TCX eBPF 模式的 `ua3f`。

```bash
# 1. 配置网卡与子网参数（WAN_IF / LAN_IF / LAN_ADDR / LAN4_CIDR）
cp configs/gateway.env.example configs/gateway.env
$EDITOR configs/gateway.env

# 2. 渲染 nftables 规则并编译 dpi-shaper
make render-nft
make build

# 3. 校验 nftables 语法（直接校验未渲染的模板会报错，必须先执行 make render-nft）
nft -c -f nftables/gateway.nft

# 4. 配置 sysctl、关闭网卡卸载、策略路由、WAN CAKE 并加载 nftables
sudo ./scripts/router-direct-routes.sh

# 5. 安装二进制与 systemd 单元并启动
sudo make install
sudo cp systemd/*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now dpi-shaper ua3f ingress-cake
```

前端若使用 OpenWrt/ImmortalWrt `MT76x2E + trelay` 无线桥接，可将 `scripts/mt76-trelay-watchdog.sh` 部署到桥接路由器上定时巡检。

## 目录结构

```text
.
├── cmd/dpi-shaper/                # dpi-shaper 入口
├── internal/shaper/               # TPROXY、QUIC VN、微切片、对冲拨号、死节点、自适应 CAKE
│   ├── production.go
│   └── production_test.go
├── configs/
│   ├── gateway.env.example        # 网卡、网段、fwmark 与 CAKE 参数模板
│   └── ua3f-ebpf.yaml             # 仅启用 4 个 WAN TCX eBPF hook 的 UA3F 配置
├── nftables/
│   └── gateway.nft.tmpl           # nftables 分层规则模板
├── scripts/
│   ├── router-direct-routes.sh    # sysctl、ethtool、策略路由表 142、WAN CAKE 与 nft 加载
│   └── mt76-trelay-watchdog.sh    # OpenWrt MT76x2E + trelay 看门狗
├── systemd/                       # dpi-shaper.service / ua3f.service / ingress-cake.service
├── docs/
│   ├── acceptance-report.md       # 实测验收数据
│   └── dpi-detection-landscape.md # 雨滴 DPI 检测面与机制记录
└── Makefile                       # render-nft / build / test / install / check-sanitize
```

## 排障与校验

```bash
# 查看 dpi-shaper 实时统计
curl -s http://127.0.0.1:9092/stats | jq .

# 检查是否有 LAN 原始 TCP 漏出 WAN（正常应恒为 packets 0）
sudo nft list chain inet router forward | grep LAN-WAN-TCP-LEAK

# 查看 WAN CAKE 队列状态与实时带宽档位
tc -s qdisc show dev "${WAN_IF:-eth0}"

# 抓 WAN 出口 SYN 确认 TTL=64、IPID=0、无 TCP Timestamp
sudo tcpdump -ni "${WAN_IF:-eth0}" -vv 'tcp[tcpflags] & tcp-syn != 0' -c 10

# 提交前执行脱敏检查（确保无真实校内 IP / MAC / 账号残留，应返回 0 hits）
make check-sanitize
```
