# PPE IPv6 提取规则 / 哈希实现逆向笔记（tm.ko）

来源：`~/scripts/zte-router/work/kmodule_out/sq/tm.ko`（未 strip）。
nm 符号地址 = Ghidra 地址 - 0x10000。

## 方法

用 Unicorn 2.1.4 模拟链接后的 tm.ko（`/tmp/tm-dis/emu.elf`，stubs.c 替 61 个未定义符号），
从 `tm_acl_fast_init` 进入，顺序执行 `aclRamInit.part.9`、`tm_acl_fast_add_v4v6`、
`cla_set_hash_table`、`cla_set_extra_rule_table`。对 IPv4/IPv6 TCP/UDP 会话分别构造
tuple，记录寄存器写表数据（CLA 规则/索引 RAM、HASH0/HASH1 表项、AGING 槽）以及哈希槽地址。
分析脚本与反编译中间件在 `/tmp/tm-dis/`（临时，不入库）；Ghidra 工程 `/tmp/ghidra-proj/tmproj7|8`。

## 表常量

IPv6 extract index（10，5 字；前缀 0..15，末字第 2 位选 slot 2 → rule 2，flags 0x15）：

```
0x03020100, 0x07060504, 0x0b0a0908, 0x0f0e0d0c, 0x00150004
```

IPv6 rule 2（17 字，mem_ctrl=0；rule 3 相同但 mem_ctrl=1）：

```
0xe1828406, 0x16284880, 0x01e3868c, 0x94264889, 0xfff0000a,
0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
0xffffffff, 0xffffffff, 0xffffffff, 0x0fffffff,
0x01300000, 0xdb6db6db, 0x00db6db6
```

19 窗口（offset_type=3 = IPv6 偏移，mask/offset 如下；hash_len=19）：
Next Header: offset 6 mask 0xff00；源地址: offset 8..22 步长 2, mask 0xffff（8 个）；
目的地址: offset 24..38 步长 2, mask 0xffff（8 个）；源/目的端口: offset 40/42 mask 0xffff。

## 哈希

- 键 45 字节位流：outport 0..4；inport 5..16；tag_level 17..19；l2_type 20..21；pppoe 22；
  ex_rule_id 23..31；rule_mode/direct 32；extra_data[20] 16 位半字从 bit 33 起。
  IPv6 半字序列：`proto<<8`, `saddr[0..7]`, `daddr[0..7]`, `sport`, `dport`（big-endian 半字转 CPU 顺序后写入位流）。
- 槽：
  - HASH0：`slot0 = crc32_msb(poly 0x04c11db7, key) & 0xff`（表 2，0..255）
  - HASH1：`slot1 = 256 + (crc32_msb(poly 0x1edc6f41, key) & 0x7f)`（表 3）
  - CRC 为 MSB-first、字节逆序（从 key[44] 到 key[0]）、无初值/末异或。
- 模拟对照：IPv6 TCP 原厂写入槽地址 0xc4，与驱动实算一致；v4 rule 0x90/0x98 映射亦逐字节核对。

## 60 字节哈希表项布局

- byte 0x0f 高半字节 = extract rule id 低半字节；byte 0x10 低半字节 = extract rule id 高半字节；
  byte0 bit6 valid_en（v4 0x98 → byte0x0f=0x80, byte0x10=0x49；v6 rule 2 → 0x20, 0x40）。
- key 半字从 byte 0x13 起；v4 9 字，v6 15 字（驱动 `zx_ppe_hash_entry()` 输出经模拟比对逐字节一致）。
- 驱动的 word0 = `FIELD_PREP(ZX_CLA_W0_FLOW, flow) | FWD | EGRESS | BITS`；word1 =
  `0xfa11c000 | len_delta bits`；word2 = `0x00000608`；word3 = `(rule & 0xf) << 28`。

## PM flow（12 字节）位域

bit0 dMAC 替换，bit1 sMAC 替换，bit2..33 端口（sport 18..33, dport 2..17），bit34 递减
TTL/hop limit，bit35 更新 L4 校验和，bit36 更新 IPv4 校验和，bit37..40 dport/sport/dip/sip
改写使能，bit41..44 subnet，bit50..58 next-hop，bit59..68 SUB。IPv6 不重写地址/端口：
bit35/36 = 0；v4 = 1。