# PPE IPv6 硬件卸载、流表驱逐、Wi-Fi 上行 GSO 卸载与 E2633 身份（2026-12-20）

本 fork 在 2026-12-20 完成三项数据面增强、一处产品身份改名，并在实机（ZTE ZXHN E2633，
ZX279128S，SkyHigh 128 MiB SPI-NAND，OpenWrt SNAPSHOT r0-db8b8d4 / kernel 6.18.55）上做了
实流验证。代码改动均在 `overlay/` 与构建脚本内，未改上游内核源码树。

## 1. 改动总览

| 项目 | 文件 | 说明 |
|---|---|---|
| IPv6 TCPUDP PPE 卸载 | `zx279128s-ppe.c`、`zx279128s-eth.h` | 加载原厂 IPv6 提取规则（index 10 / rule 2）、19 半字 key、v6 哈希项与 PM flow 项；`ppe_ipv6` 模块参数；trap 只在 IPv6 规则加载后才关 |
| PPE 流表驱逐 | `zx279128s-ppe.c`、`zx279128s-eth.h`、`zx279128s-main.c` | 满表时按优先级驱逐：不在用 UDP → 在用 UDP → 空闲 ≥60 s 的 TCP（UDP 不驱逐 TCP）；`ppe_evict`、`ppe_tcp_reserve` 参数；debugfs `dma_state` 新增 `ppe_udp=`、`ppe_evicted=` |
| Wi-Fi 上行 GSO 卸载 | `zx279128s-idm.c` | IDM 上行钩子支持 GRO/GSO 大 skb：先 `__skb_gso_segment()` 拆分后逐段送入 IDM TX 环；不再限纯 ACK，TCP/UDP 数据与 ACK 同路径保序；握手/拆连/分片/IP 选项仍走 CPU |
| E2633 身份 | DTS、`Makefile.e2631`、`02_network`、`11-mt76-caldata`、`96-e2631-apk-feeds`、`e2631-fwslot.c`、构建/校验/收集脚本 | 见 §5 |

## 2. 硬件背景与常量

PPE 表结构（与上游驱动一致）：

- 127 个 flow 项（classifier word0 的 rewrite index 只有 7 bit，`ZX_PPE_FLOWS` 不能调大）。
- 哈希表 384 槽：bank0 0–255（HASH0）、bank1 256–383（HASH1）；next-hop 512 项；subnet 16 项。
- PM flow 项 12 字节（小端位域）：bit0/1 替换 dMAC/sMAC，bit2..33 端口，bit34 递减 TTL/hop limit，
  bit35 更新 L4 校验和，bit36 更新 IPv4 校验和，bit37..40 端口/地址改写使能，bit41..44 subnet，
  bit50..58 next-hop，bit59..68 SUB 项。
- IPv4 提取规则：index 9，rule `0x98`（`ZX_PPE_V4_INDEX/RULE`）。

### 原厂 IPv6 规则逆向（tm.ko）

证据来源：`~/scripts/zte-router/work/kmodule_out/sq/tm.ko`（未 strip，nm 地址 = Ghidra 地址 - 0x10000）。
用 Unicorn 2.1.4 模拟链接后的 tm.ko（`/tmp/tm-dis/emu.elf`，61 个未定义符号桩），逐步执行了
`tm_acl_fast_init`、`aclRamInit.part.9`、`tm_acl_fast_add_v4v6`、`cla_set_hash_table`、
`cla_set_extra_rule_table`，读出原厂写入硬件的表项。

- **IPv6 index 10**（5 字）：

  ```
  0x03020100, 0x07060504, 0x0b0a0908, 0x0f0e0d0c, 0x00150004
  ```

  前 4 字 extract_index[0..15] = 0..15；末字 `0x00150004`：低字节 `0x04` = index_valid bit2
  （slot 2 → rule 2），高字节 `0x15` = valid_en / nomatch_cfg / ext_mode。nomatch 送 CPU。
- **IPv6 rule 2**（17 字，与 rule 3 相同但 mem_ctrl = 1；本实现取 rule 2，mem_ctrl = 0）：

  ```
  0xe1828406, 0x16284880, 0x01e3868c, 0x94264889, 0xfff0000a,
  0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
  0xffffffff, 0xffffffff, 0xffffffff, 0x0fffffff,
  0x01300000, 0xdb6db6db, 0x00db6db6
  ```

  19 个提取窗口（全部 offset_type = 3 = IPv6 偏移，hash_len = 19）：

  | 窗口 | 偏移 | 掩码 | 含义 |
  |---|---|---|---|
  | 1 | 6 | `0xff00` | Next Header（IPv6 头 offset 6 的高字节） |
  | 2–9 | 8,10,…,22 | `0xffff` | 源地址 8 个 16 位半字 |
  | 10–17 | 24,26,…,38 | `0xffff` | 目的地址 8 个 16 位半字 |
  | 18–19 | 40,42 | `0xffff` | 源端口、目的端口 |

- **哈希键（45 字节位流）**：bit 0..4 outport；5..16 inport；17..19 tag_level；20..21 l2_type；
  22 pppoe；23..31 ex_rule_id（9 bit，rule id）；32 rule_mode/direct；从 bit 33 起是
  `extra_data[20]`（每半字 16 bit）。v6 的 19 个半字依次为：`[proto<<8, saddr0..7, daddr0..7, sport, dport]`；
  v4 为 7 个半字。哈希槽：

  ```
  slot0 = crc32_msb(0x04c11db7, key[45]) & 0xff          (HASH0)
  slot1 = 256 + (crc32_msb(0x1edc6f41, key[45]) & 0x7f)  (HASH1)
  ```

  CRC 为 MSB-first、按字节逆序、无初值/末异或。用 Python 复算的键与槽地址（0xc4）与原厂模拟逐字节一致。
- **60 字节哈希表项**：byte 0x0f 高半字节 = extract rule id 低半字节、byte 0x10 低半字节 =
  extract rule id 高半字节，bit6 = valid_en；key 半字从 byte 0x13 起。v4 rule `0x98` →
  `byte0x0f=0x80, byte0x10=0x49`；v6 rule 2 → `byte0x0f=0x20, byte0x10=0x40`。驱动的
  `zx_ppe_hash_entry()` 输出（v4 9 字 / v6 15 字）与原厂模拟逐字节一致。
- **PM flow 项**：IPv6 流不重写地址/端口（无 NAT66/端口 DNAT），只替换 MAC 并递减 hop limit；
  PM flow 的 bit35（L4 校验和）与 bit36（IPv4 校验和）置 0，v4 置 1。

### 驱动实现

- `zx_ppe_tuple` 增加 `bool v6` 和 `saddr6/daddr6`；`zx_ppe_halfwords()` 返回 v6 19 半字，
  `zx_ppe_slots()` / `zx_ppe_hash_entry()` 按 45 字节键与 v6 15 字输出。
- `zx_ppe_flow_add()` 的 control 分支接受 `FLOW_DISSECTOR_KEY_IPV6_ADDRS`；BASIC 检查
  `n_proto = ETH_P_IPV6`；端口/地址从 `IPV6_ADDRS` 取。
- 拒绝：任何 IPv6 mangle（`IP6` 分支）、IPv4/TCP/UDP mangle 作用于 v6、PPPoE、Wi-Fi 入口的
  v6 流（`t.v6 && up`）、`ppe_ipv6=0` 或 v6 规则未加载时的 v6 流（返回 `-EOPNOTSUPP`，
  走软件路径）。IPv6 未被归类为 TCP/UDP 的也拒绝。
- `zx_ppe_start()` 先写 v6 index/rule（`ZX_PPE_V6_INDEX=10`、`ZX_PPE_V6_RULE=2`），设置
  `adapter->ppe_ipv6_active = zx_ppe_ipv6`；`dmesg` 输出 `IPv6 flow offload enabled`；
  `zx_ppe_stop()` 清 `ppe_ipv6_active` 并清 v6 规则、再清 v4 规则。
- `zx_update_traps()`：IPv6 ethertype trap 只在 IPv6 规则加载后才关闭：

  ```c
  v6 = ppe ? !READ_ONCE(adapter->ppe_ipv6_active) : !sw;
  writel((fwd ? 0 : ETH_P_IP << 16) | (v6 ? ETH_P_IPV6 : 0), base + ZX_SPA_TRAP_ETH_TYPE);
  ```

  即 `ppe_ipv6=0` 时 IPv6 仍被 trap 到 CPU，避免 IPv6 无规则时被硬件丢包（PPE-IPV6-TCP）。
- 参数：`/sys/module/zx279128s_eth/parameters/ppe_ipv6`（默认 Y）、`ppe_evict`（默认 Y）、
  `ppe_tcp_reserve`（默认 32）。

## 3. PPE 流表驱逐

- 硬件上限 127 条不变（上层 `ZX_PPE_FLOWS` 仍是 127）；问题在于 P2P/DHT 短命 UDP 与空闲 TCP
  长期占满槽位。
- 驱逐策略（`zx_ppe_victim_rank`）：
  - 不在用（hit=0）的 UDP：rank 0；
  - 在用（hit=1）的 UDP：rank 1；
  - 仅当新流是 TCP 且该表项未被命中、空闲 ≥ `ZX_PPE_TCP_IDLE_EVICT`（60 s）：rank 2；
  - 其它返回 -1（不可驱逐）。
- `zx_ppe_evict` 开启时：slot 冲突先只在两个候选槽找 victim；若表项数达到
  `127 - 1 - reserve`（UDP 的 reserve = `ppe_tcp_reserve`，TCP 为 0）则在全表找 victim；
  UDP 新流只接受 rank 0 的 victim（只替换空闲 UDP）；找不到返回 `-ENOSPC`/`-EBUSY`，
  `ppe_add_fail++`。被驱逐的流保留在内核软件 flowtable 中。
- `dma_state` 新增 `ppe_udp=`（当前表中 UDP 项数）与 `ppe_evicted=`（累计驱逐数）。
- 实测：切换流表/压力下 `ppe_evicted` 从 244 增至 1062；`/etc/sysctl.d/12-flowtable-udp.conf`
  把 `nf_flowtable_udp_timeout` 设为 5 s 以减少 UDP 占槽（用户态配置，不在本仓库）。

## 4. Wi-Fi 上行 GSO 卸载（IDM）

- `zx_idm_up_hook()` 原来只接管纯 TCP ACK 与 UDP（非 GSO、≤ MTU 的包），GRO 合并后的上行数据
  （GSO skb）仍留给 CPU，且要求 `tot_len == iph + th`。
- 现在：去掉 GSO/载荷限制与纯 ACK 判定；对 `skb_is_gso(skb)` 的包先
  `__skb_gso_segment(skb, 0, false)`（先把 MAC 头推回 `skb->data`），拆分后逐段
  `zx_idm_xmit()`，`up_diverted++`；非 GSO 包照旧。原 GSO skb 被 `kfree_skb()`。
  分段失败（`IS_ERR_OR_NULL`）时回退 `NF_ACCEPT` 走 CPU。
- 入口条件保留：`ppe_up_count` 非 0、`idm_up=1`、proto 为 IPv4、TCP 无 SYN/FIN/RST、
  非分片、IHL=5、TTL>1、目的 MAC 为网桥地址、并有 PPE 上行表项（`zx_ppe_up_lookup`）。
- 这样同一条卸载流的 ACK 与数据都走 IDM TX 环，不会两条路径乱序；握手/拆连、分片、IP 选项、
  将尽 TTL 仍走 CPU。
- 验证见 §6。

## 5. E2633 身份改名

- DTS：`overlay/target/linux/sanechips/dts/zx279128s-zte-zxhn-e2633.dts`（旧 e2631 文件列入
  `overlay-removed.txt`）：`model = "ZTE ZXHN E2633"`、
  `compatible = "zte,zxhn-e2633", "zte,zx279128s"`。
- 镜像：`image/Makefile.e2631` 改为 `Device/zte_zxhn-e2633`、`DEVICE_MODEL := ZXHN E2633`、
  `DEVICE_DTS := zx279128s-zte-zxhn-e2633`、`TARGET_DEVICES += zte_zxhn-e2633`。
- board_name 消费方：`base-files/etc/board.d/02_network`、
  `base-files/etc/hotplug.d/firmware/11-mt76-caldata`（两条 case）、
  `base-files/etc/uci-defaults/96-e2631-apk-feeds` 改为 `zte,zxhn-e2633`。
- `e2631-fwslot`：`PRODUCT` 改为 `"ZXHN E2633 V1.0.0"`（报错/成功文案同步 E2633）。
  新固件 `/usr/sbin/e2631-fwslot` 在旧补丁偏移 0x10314 处已是 `'3'`，因此以后路径 A 刷机
  不再需要手工 1 字节补丁（从 12-18 等旧固件刷过去时仍需 `/tmp/fwslot-e2633`）。
- 构建/校验/收集：`apply.sh`、`seed/e2631.config`、`scripts/{bootstrap,build,check}.sh`、
  `wsl/{apply-gate,build,collect}.sh`、`wsl/INDEX.md`、`host/release.mjs`、
  `tools/{verify_img,make_fixture}.mjs` 同步 E2633；产物名变为
  `openwrt-sanechips-generic-zte_zxhn-e2633-*`，sysupgrade 目录 `sysupgrade-zte_zxhn-e2633`，
  DTB 为 `e2633.dtb`。
- 构建体验：OpenWrt `tmp/.targetinfo` / `tmp/.config-target.in` 遇到 `Makefile.e2631` 变更不会
  自动重扫，改完 profile 需删除/touch 缓存后重新 `make defconfig`。

## 6. 实机验证（2026-12-20）

固件：`~/scripts/zte-router/firmware/e2633-head-openwrt-ppe-ipv6-20261220-r2.bin`
（22,020,628 B，sha256 `84392a963f0cabc2c7e4bdfd7a16e2e0aa047cda2a7a9f23419c87a253cfa2da`；
源包 `out/e2631-openwrt-20261220-113621.bin`，body 逐字节一致）。路径 A 原地刷 slot1 → serial 10。

启动日志与参数：

```
zx279128s-eth 92000000.ethernet: hardware flow offload enabled
zx279128s-eth 92000000.ethernet: IPv6 flow offload enabled
/sys/module/zx279128s_eth/parameters/ppe_ipv6 = Y
/sys/module/zx279128s_eth/parameters/ppe_evict = Y
board_name = zte,zxhn-e2633   /proc/device-tree/model = "ZTE ZXHN E2633"
```

观测入口（关键）：

- `/proc/net/nf_conntrack` 的 `[HW_OFFLOAD]` 标记（内核在硬件卸载成功后置 `IPS_HW_OFFLOAD_BIT`；
  软件 flowtable 只显示 `[OFFLOAD]`）。
- `/sys/kernel/debug/92000000.ethernet/dma_state`：`ppe_active/ppe_flows/ppe_add_fail/ppe_udp/ppe_evicted`。
- `/sys/kernel/debug/92000000.ethernet/idm`：`bridge/flows/up_entries/rx/rx_bytes/tx/tx_done/up_diverted/irqs`。

### 6.1 IPv6 TCP 卸载

机器 LAN 原本无全局 IPv6 前缀，测试只改运行时（不写 UCI）：

1. 路由器加 `ip -6 route add 2408:820c:8f09:2380::40:10/128 dev br-lan`；
   `net.ipv6.conf.wan.proxy_ndp=1`，`ip -6 neigh add proxy 2408:820c:8f09:2380::40:10 dev wan`
   （回程到 soft-router 的 br0 地址）。
2. soft-router 端用 `setsockopt(SO_MARK=0x539)` 绕开本机 mihomo `output_tproxy_mark`，
   bind 源地址 `::40:10` 连清华 TUNA IPv6（`2402:f000:1:400::2:443`）下载 `ls-lR.gz`。
3. 为让 PPE 有空位且只测试 IPv6：先备份 nft ruleset，然后在运行时删除 `flow add @ft` 规则与
   `flowtable ft`（触发 `zx_ppe_stop` 清空 127 条旧项：`ppe_active=0 ppe_flows=0`），重建同样的
   flowtable 并只插入 IPv6 的 `flow add @ft` 规则（`meta nfproto ipv6 meta l4proto { tcp, udp }`）。
4. 结果：conntrack 条目出现 `[HW_OFFLOAD]`；`dma_state ppe_flows=2`（双向各一条），
   `ppe_add_fail` 不增长；传输结束后 `ppe_flows` 回 0。
5. 结束后 `/etc/init.d/firewall reload` 恢复通用规则，删除临时路由/代理邻居并 `proxy_ndp=0`。

### 6.2 IPv6 UDP 卸载

- 源 `::40:10` 向 TUNA IPv6 NTP `2402:f000:1:416:101:6:6:172:123` 发 40 个请求/收 40 个应答；
- conntrack `[HW_OFFLOAD]`，`dma_state ppe_flows=2 ppe_udp=2`，`ppe_add_fail` 不增。

### 6.3 Wi-Fi 部分卸载 / IDM 上行 GSO

- 使用 Wi-Fi 2.4G 客户端 MIX2（`192.168.40.61`，phy0-ap0）：临时在手机 `table wlan0` 加
  `203.107.6.88/32 via 192.168.40.1`（让流量走 E2633 路由而不是软路由 40.10；手机 ShellCrash
  只拦 TCP/DNS，因此用 UDP NTP）。E2633 端临时 nft 规则只匹配 `ip saddr 192.168.40.61` 做 flow add。
- 结果（手机发 40 个 NTP 请求收 40 个应答）：
  - conntrack：`[HW_OFFLOAD]`；
  - `dma_state ppe_flows=2 ppe_udp=2`；
  - `idm`: `bridge=br-lan flows=1 up_entries=1`
    `rx=39 rx_bytes=3510 rx_bad_len=0 rx_nomem=0`
    `tx=38 tx_done=38 tx_full=0 tx_err=0 inflight=0 up_diverted=38`
    `irqs=39 (linux irq 31) storms=0 napi_thread=napi/dummy#-3 cpu 1`
  - dmesg: `zx279128s-eth 92000000.ethernet: IDM: flows of Wi-Fi stations on br-lan offloaded`
- 说明下行经 IDM RX 环（`rx/rx_bytes`）与上行经 IDM TX 环（`tx/tx_done/up_diverted`）都在工作；
  手机端测试后删除 `/32` 路由，路由器 `firewall reload` 恢复。

### 6.4 流表驱逐与负载

- `ppe_evicted` 244 → 1062（firewall reload/流表压力期间），空表重建后正常回填；
- 刷机启动后一度 load 190（kworker/u9 558）：原因是 NAS(.54) BT 重连（约 2.5k conntrack、20k pps，
  大量新建 UDP/TCP 短流触发 `ppe_add_fail`）+ adblock-fast 刷新；流量回落后 1m load 0.6–2，
  CPU 90% idle，kworker 76。属观测性现象，不是驱动故障。
- 硬件 127 条上限不变，驱逐只缓解「空闲流长期占位」。`ppe_udp=0` 表示当时表内全是 TCP；
  IPv6/IDM 测试用临时清空表绕开了满表竞争（生产状态满表时新流按驱逐规则处理）。

## 7. 限制与未做

- 127 条是分类器 7-bit rewrite index 的硬上限，无法软件扩大。
- PPPoE 真线验证未做（用户明确跳过）；IPv6 PPPoE 流在驱动里显式拒绝。
- 链路协商/产品型号：改 E2633 身份后仅适用于 E2633 硬件（本机即 E2633；E2631 头包不能引导）。
- `dmesg` 仍会有 ONT DHCPv6 下发 `::1` 导致的 `IPv6 duplicate address ... used by 00:e0:fc:00:91:26`
  警告（上游 ONT 行为，不影响转发）。
- IPv6 不做地址/端口改写，故不卸载 NAT66 / 端口映射的 v6 流；v6 只卸载纯路由转发流。

## 8. 相关文件

- 驱动：`overlay/target/linux/sanechips/files/drivers/net/ethernet/zte/`
  （`zx279128s-ppe.c`、`zx279128s-eth.h`、`zx279128s-idm.c`、`zx279128s-main.c`）。
- DTS：`overlay/target/linux/sanechips/dts/zx279128s-zte-zxhn-e2633.dts`。
- 本项目运维记录：`~/scripts/zte-router/docs/10-20261220-PPE-IPv6硬件卸载-流表驱逐-WiFi部分卸载与E2633改名.md`。
- 逆向存根：`re/ppe-ipv6/NOTES.md`。

## 9. r3（2026-12-20 下午）：victim 扫描失败路径降负载

现场：表内有 ~97 项（TCP 88 + UDP 9）、`ppe_count` ≥ 95 时 UDP 新流触发全表 victim 扫描，
内核 `flow_offload_refresh` 对未卸载的活跃流约每 1 s 重新 `flow_offload_add`；失败时
`zx_ppe_find_victim()` 逐项调 `zx_ppe_entry_hit()` → `zx_pp_read_word0()`（慢速间接读），
一次 ~40 ms，`kworker/u9:*-nf_ft_offload_add` 占 8–9% 单核并抬 loadavg。

改动（`zx279128s-ppe.c`、`zx279128s-eth.h`、`zx279128s-main.c`）：

- `zx_ppe_victim_rank()` 惰性读命中位：UDP 项仍读；TCP 项仅当新流为 TCP 且
  `last_used + ZX_PPE_TCP_IDLE_EVICT` 已过才读。UDP 新流的全表扫描只读 UDP 项，
  TCP 新流只读 UDP 项 + 超过 60 s 的 TCP 项，语义逐分支保持等价。
- 全表扫描失败按协议退避 `ZX_PPE_VICTIM_BACKOFF = 2 * HZ`：
  `adapter->ppe_novictim_until[2]`（0=TCP，1=UDP），退避期内直接返回 `-ENOSPC` 并
  `ppe_scan_skips++`；`zx_ppe_start()` 初始化两个时间戳为 `jiffies`。
- `dma_state` 新增一行 `ppe_scans=%u ppe_scan_skips=%u`。
- `apply.sh` 增加断言 `overlay ppe.c backs off failed victim scans`；`ppe.c` 对 base diff
  `+597/-77`（上限 +620/-90）。

r3 固件 `e2633-head-openwrt-ppe-ipv6-20261220-r3.bin`（22,020,628 B，
sha256 `d17f04f1afeaa87322af006bb2f0cd7adfab529d4bd609466337af3397006a6a`；源包
`out/e2631-openwrt-20261220-142237.bin`）路径 A 刷 slot1 serial 11，配置无损（599/600 upper md5 不变，
仅 tailscale dns cache 自动刷新）。实机 60 s 采样：`ppe_add_fail` +531（8.85/s）、
`ppe_scan_skips` +470（零硬件读跳过）、`ppe_scans` +205（成功驱逐扫描，仅少量 UDP 读）、
`ppe_evicted` +201；全部 kworker 合计 0.86 s CPU（≈1.4% 单核），nf_ft_offload 线程约 0.2% 单核，
top 95–100% idle、loadavg 0.3–0.6。完整记录：`~/scripts/zte-router/docs/14-20261220-r3驱动优化-流表失败路径降负载与刷机.md`。

### 9.1 吞吐回归验证（同日，穿盒 1G 线速）

- 从 soft-router（`enp1s0` 1000M 接 E2633 LAN）绕过本机透明代理（`SO_MARK=0x539`）直连 NJU 镜像下载 Ubuntu ISO：
  单流 **916 Mbps**（114.5 MB/s，6 s 687 MB）；8 并发流合计 **913 Mbps**（108.8 MB/s）。
- 8 并发流期间 E2633：`ppe_flows` 104 → 127（硬件表满）、`/proc/stat` 两核约 32% 忙、loadavg 0.27→0.65；
  wan/lan1 无新增 errors。经 soft-router mihomo 用户态单流约 765 Mbps。
- 结论：r3 的惰性命中位读 + 2 s 退避无吞吐回归，穿越 NAT+PPE 转发保持 1G 线速（约 97%）。
  项目改动已提交 21f9f60（r2/r3）；记录见 `~/scripts/zte-router/docs/15-20261220-网速实测与迅雷下载链路评估.md`、
  本目录 `有线吞吐测量-2026-10-29.md` 2026-12-20 复测节。