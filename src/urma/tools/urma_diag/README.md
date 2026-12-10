# urma_diag 使用指南

`urma_diag` 是基于 URMA（Unified Remote Memory Access）的诊断工具：在 write/read 打流的同时完成**内存完整性校验**，把错误定位到 **bit 级**，并输出每轮打流的**带宽统计**。

---

## 一、功能特性

| 特性 | 说明 |
|------|------|
| 操作类型 | `write`（WRITE_IMM）/ `read`（READ），支持后续扩展 send |
| 内存完整性校验 | 4 种码型填充源数据，校验落地端数据逐 bit 比对 |
| bit 级错误定位 | LSB-first，输出每个出错 bit 的绝对位置，每轮最多 50 个 |
| 校验失败继续 | 校验失败打印日志后继续打流，不退出；成功输出 `N: success!`；单轮超时输出 `N: failed (recv poll timeout)` 并继续（失败轮也做同步，两端不会错位） |
| 带宽统计 | 每轮打流的 BW peak / BW average / MsgRate，单位可选 |
| 多打多 | `--pair_num` 支持多打一 / 1 打多 / 9 打 9 |
| 多 jetty | `-J` 单进程内多 jetty 并发 |
| 单端数据量 | 无硬性上限，由设备能力（max_write_size/max_read_size 等）决定 |
| 可中断 | Ctrl-C 两端在有界时间内退出（退出码 1）：中断方发 `'Q'` 通知对端，阻塞中的控制面等待也会被 SIGINT 打断 |

### 码型（`--pattern_index`）

| index | 码型 | 说明 | 附加参数 |
|-------|------|------|---------|
| 1 | 4KiB 码型 A | 三角波（16 基值 0→15→0） | 无 |
| 2 | 4KiB 码型 B | 滑动窗口（对角线下滑） | 无 |
| 3 | PRBS31 | 伪随机（`x^31+x^28+1`，连续 LFSR，周期 2^31-1） | `--pattern_seed <n>` |
| 4 | 自定义字符串 | 按字符串循环填充 | `--pattern_str <s>` |

### 输出格式

```
# 校验成功
0: success!

# 校验失败（两行：轮次:位置 + 轮次:总数，截断标记在第二行末尾；冒号后没有空格）
2:8193 16385
2:2

# 单轮数据面失败（轮次: failed (侧 原因)）。write 模式打印 server 侧 recv 结果，client 自身失败另起一行 send；
# 原因：poll timeout / fatal error / interrupted
3: failed (recv poll timeout)

# CR 错误（--enable_err_continue 下继续收发；默认遇到 CR 错误即本轮失败并终止测试）
4: success!
4: 2 send CQE error(s)

# 全部轮次后（有失败时）汇总
urma_diag: 3/4 rounds passed, 1 failed round(s), 3 bit error(s)

# 带宽统计（client 端）
 bytes      iterations  BW peak[MiB/sec]  BW average[MiB/sec]  MsgRate[Mpps]
 16777216   36          41826.91        41826.91          0.002614
```

### 退出码

| 退出码 | 含义 |
|--------|------|
| 0 | 全部轮次通过 |
| 1 | 前置错误 / 控制面断链 / 被 Ctrl-C 中断 / 对端中断或终止 |
| 2 | 存在 bit 校验错误或失败轮次（单轮超时、`--enable_err_continue` 下的 CR 错误） |

---

## 二、构建

urma_diag 作为子目录由 `src/urma/tools/CMakeLists.txt` 统一构建（与 urma_perftest 一致），需从仓库根目录构建：

```bash
cd <umdk>
cmake -B build && cmake --build build --target urma_diag

# 可选：启用故障注入（测试用，默认关闭）
cmake -B build -DDIAG_ENABLE_INJECT=ON && cmake --build build --target urma_diag
```

---

## 三、快速开始

```bash
# server（不带 -S，监听等待；--bind_ip 绑定 server 本端网卡 IP）
./urma_diag --op write -d <dev> --eid_idx 0 -l 4 -s 256M -n 4 --pattern_index 1 \
    --bind_ip <server_ip> --hugepage_size 2MB

# client（带 -S 指向 server；--bind_ip 绑定 client 本端网卡 IP）
./urma_diag --op write -d <dev> --eid_idx 0 -l 4 -s 256M -n 4 --pattern_index 1 \
    --bind_ip <client_ip> --hugepage_size 2MB -S <server_ip>
```

---

## 四、参数说明

### Operation

| 参数 | 说明 | 默认 |
|------|------|------|
| `--op <write\|read>` | 操作类型 | `write` |

### Device / connection

| 参数 | 说明 | 默认 |
|------|------|------|
| `-d, --dev <name>` | UB 设备名（必填） | — |
| `-S, --server <addr>` | 服务端地址；缺省 = server 角色 | 无（server） |
| `-P, --port <port>` | TCP 控制端口；多打多时 client 连 `port+i` | `21115` |
| `--eid_idx <idx>` | 设备 EID 索引（多进程隔离） | `0` |
| `--jetty_id <id>` | jetty id（0=自动分配，非 0 须唯一） | `0` |
| `--enable_ipv6` | IPv6 控制面 | 关 |
| `--bind_ip <ip>` | 绑定本地 IP（多网卡） | 无 |

### Traffic

| 参数 | 说明 | 默认 |
|------|------|------|
| `-n, --iters <n>` | 轮次（校验次数），必须 ≥ 1 | `4` |
| `-l, --jfs_post_list <n>` | 在途 WR（一次 post 的 WQE 数） | `4` |
| `-J, --jettys <n>` | jetty 数（`--pair_num` 开启时被覆盖） | `1` |
| `-s, --size <size>` | 单包大小，支持 `K/M/G` 后缀 | `16MiB` |
| `-Q, --cq_mod <n>` | 每 N 个 WR 产生一条 CQE | `1` |
| `-p, --trans_mode <mode>` | 0=RM 1=RC 2=UM(拒绝) | `0`(RM) |
| `-T, --jfs_depth <n>` | 发送队列深度 | `128` |
| `-C, --jfc_depth <n>` | 完成队列深度 | `4096` |
| `-w, --warm_up` | 预热轮（不计入统计） | 关 |
| `--rate_limit <rate>` | 限速（Gbps，> 0） | 不限 |

### Queue / reliability

| 参数 | 说明 | 默认 |
|------|------|------|
| `-c, --jfc_inline` | jfc inline | 关 |
| `-e, --use_jfce` | jfc 事件模式（wait/ack/rearm） | 关 |
| `-L, --lock_free` | jetty/jfc 无锁 | 关 |
| `-j, --share_jfr <bool>` | 共享 jfr（UB 设备强制） | 关 |
| `--jettys_pre_jfr <n>` | 多少个 jetty 共享一个 jfr | `jettys` |
| `-E, --err_timeout <n>` | 错误超时 | 典型值 |
| `-O, --priority <n>` | jetty 优先级 0-15 | `0` |
| `--wait_jfc_timeout <ms>` | jfce 等待超时（不超过单轮 poll 超时；`-1` 无限） | `1000` |
| `--error_suspend` | jfs 错误挂起 | 关 |
| `--enable_err_continue` | 遇到 CR 错误继续收发并逐轮统计；默认遇到 CR 错误即本轮失败、同步后终止测试（对齐 perftest） | 关 |
| `--sge_num <n>` | 每个 WR 的 SGE 数 | `1` |

### Pattern

| 参数 | 说明 | 默认 |
|------|------|------|
| `--pattern_index <1-4>` | 码型索引 | `1` |
| `--pattern_seed <n>` | PRBS31 种子（pattern 3） | `0` |
| `--pattern_str <s>` | 自定义字符串（pattern 4） | 无 |

### Multi-pair（多打多）

| 参数 | 说明 | 默认 |
|------|------|------|
| `--pair_num <n>` | 连接数；server=client 数，client=server 数；开启后 jetty 自动对齐 | 关 |
| `--seg_pre_jetty` | 每个 jetty 独立内存段（`--pair_num` 强制） | 关 |

### Memory

| 参数 | 说明 | 默认 |
|------|------|------|
| `--hugepage_size <size>` | 大页大小，取值 `2MB` / `1GB` / `ANY`（对齐 perftest） | 普通内存 |
| `--page_size <size>` | 页大小 | `4096` |

### TP / UBoE

| 参数 | 说明 |
|------|------|
| `--tp_aware` | TP 感知建链 |
| `--tp_reuse` | RM 模式复用 TP |
| `--ctp` | 使用 CTP |
| `-u, --uboe` | 使能 UBoE |
| `--sip <ip>` / `--dip <ip>` | UBoE 源/目的 IP |
| `--dscp <dscp>` / `--vlan <id>` / `--sl <sl>` | UBoE 属性 |

### Output / Misc

| 参数 | 说明 | 默认 |
|------|------|------|
| `--bw_unit <unit>` | 带宽单位 `KiB/MiB/GiB/KB/MB/GB` | `MiB` |
| `-h, --help` | 帮助 | — |
| `-V, --version` | 版本 | — |
| `-v, --verbose` | 提升日志级别（可重复，INFO→VERBOSE→VVERBOSE） | — |
---

## 五、典型场景命令

### 场景 1：大包 + 单 jetty（256MiB，在途 4，jetty 1，校验 4）

单端数据量 = 256MiB × 4 × 1 = **1GiB**。

```bash
# server
./urma_diag --op write -d udmac0d1e2 --eid_idx 0 --tp_aware --ctp --enable_ipv6 \
    -l 4 -J 1 -s 256M -n 4 --pattern_index 1 --bind_ip <server_ip> --hugepage_size 1GB

# client
./urma_diag --op write -d udmac0d1e2 --eid_idx 0 --tp_aware --ctp --enable_ipv6 \
    -l 4 -J 1 -s 256M -n 4 --pattern_index 1 --bind_ip <client_ip> --hugepage_size 1GB \
    -S <server_ip>
```

> 大包场景用 `--hugepage_size 1GB` 大页减少 TLB 抖动；主机无对应大页池时工具自动回落普通内存并打 ERROR 日志。

### 场景 2：单进程多 jetty（16MiB，在途 4，jetty 9，校验 1000）

单端数据量 = 16MiB × 4 × 9 = **576MiB**。**必须加 `--seg_pre_jetty`**（9 个 jetty 独立 buffer）。

```bash
# server
./urma_diag --op write -d udmac0d1e2 --eid_idx 0 --tp_aware --ctp --enable_ipv6 \
    -l 4 -J 9 -s 16M -n 1000 --seg_pre_jetty --pattern_index 1 \
    --bind_ip <server_ip> --hugepage_size 2MB

# client
./urma_diag --op write -d udmac0d1e2 --eid_idx 0 --tp_aware --ctp --enable_ipv6 \
    -l 4 -J 9 -s 16M -n 1000 --seg_pre_jetty --pattern_index 1 \
    --bind_ip <client_ip> --hugepage_size 2MB -S <server_ip>
```

### 场景 3：多进程（16MiB，在途 4，jetty 1，9 进程，校验 4）

用 `--pair_num` 支持三种拓扑。

#### 拓扑 A：多打一（9 client → 1 server）

```bash
# server（1 个进程，--pair_num 9 = 收 9 个 client）
./urma_diag --op write -d udmac0d1e2 --eid_idx 0 --tp_aware --ctp --enable_ipv6 \
    -l 4 -s 16M -n 4 --seg_pre_jetty --pair_num 9 --pattern_index 1 \
    --bind_ip <server_ip> --hugepage_size 2MB

# client（9 个进程，各 --pair_num 1，连同一 server）
for i in $(seq 0 8); do
  ./urma_diag --op write -d udmac0d1e2 --eid_idx $i --tp_aware --ctp --enable_ipv6 \
      -l 4 -s 16M -n 4 --seg_pre_jetty --pattern_index 1 \
      --bind_ip <client_ip> --hugepage_size 2MB -S <server_ip> &
done
```

#### 拓扑 B：9 打 9（9 client × 9 server）

```bash
# server（9 个进程，各 --pair_num 9，端口错开）
for i in $(seq 0 8); do
  ./urma_diag --op write -d udmac0d1e2 --eid_idx $i -P $((21115+i)) --tp_aware --ctp --enable_ipv6 \
      -l 4 -s 16M -n 4 --seg_pre_jetty --pair_num 9 --pattern_index 1 \
      --bind_ip <server_ip> --hugepage_size 2MB &
done

# client（9 个进程，各 --pair_num 9，连同一 server IP 的 9 个端口）
for i in $(seq 0 8); do
  ./urma_diag --op write -d udmac0d1e2 --eid_idx $i --tp_aware --ctp --enable_ipv6 \
      -l 4 -s 16M -n 4 --seg_pre_jetty --pair_num 9 --pattern_index 1 \
      --bind_ip <client_ip> --hugepage_size 2MB -S <server_ip> &
done
```

#### 拓扑 C：1 打多（1 client → 9 server）

```bash
# server（9 个进程，各 --pair_num 1，端口错开）
for i in $(seq 0 8); do
  ./urma_diag --op write -d udmac0d1e2 --eid_idx $i -P $((21115+i)) --tp_aware --ctp --enable_ipv6 \
      -l 4 -s 16M -n 4 --seg_pre_jetty --pair_num 1 --pattern_index 1 \
      --bind_ip <server_ip> --hugepage_size 2MB &
done

# client（1 个进程，--pair_num 9 = 连 9 个 server）
./urma_diag --op write -d udmac0d1e2 --eid_idx 0 --tp_aware --ctp --enable_ipv6 \
    -l 4 -s 16M -n 4 --seg_pre_jetty --pair_num 9 --pattern_index 1 \
    --bind_ip <client_ip> --hugepage_size 2MB -S <server_ip>
```

---

## 六、内存说明

| 场景 | 单端数据量 | 每端内存 |
|------|-----------|---------|
| 1 | 256MiB × 4 × 1 | 1GiB |
| 2 | 16MiB × 4 × 9 | 576MiB |
| 3 多打一 | server 576MiB / client 64MiB | 同上 |
| 3 9打9 | 每进程 576MiB | 同上 |
| 3 1打多 | server 64MiB / client 576MiB | 同上 |

> 单端数据量 = `size × l × jettys`，无硬性上限，受设备能力与内存限制。

---

## 七、注意事项

1. **`-s` 支持单位后缀**：`256M`/`256MB`/`1G`/`268435456` 均可用（1024 进制）。
2. **场景 2/3 必须 `--seg_pre_jetty`**：多 jetty 各自独立 buffer，否则共享 buffer 互相覆盖。
3. **`--pair_num` 强制 `--seg_pre_jetty`**，且 jetty 数自动对齐 pair_num。
4. **校验结果统一在 client 端打印**：write 模式 server 校验后结果经控制面传给 client，read 模式 client 本地校验，两端输出一致。
5. **write 用 WRITE_IMM**：server 端收 imm 确认数据落地；**每一轮（含超时失败轮、被中断轮）两端都恰好交换一次结果**，兼作同步屏障，client 不会超前于 server（无 RNR），单轮超时也不会让两端错位。
6. **单端数据量无硬性上限**：受设备能力（max_write_size/max_read_size）与内存限制，`check_dev_cap` 检查设备能力。
7. **Ctrl-C 可随时中断**：中断方退出前向对端发送 1 字节 `'Q'`（write 模式），对端在下一轮边界识别后退出；仍在数据面/控制面等待的一方也会被 SIGINT 打断。两端退出码为 1。
8. **数值参数严格校验**：`-n`/`-l`/`-J`/`-Q`/`-s` 等只接受完整的十进制（或 `0x` 十六进制）数字，`-n` 必须 ≥ 1。

---

## 八、故障注入（测试用，可选）

编译时启用 `-DDIAG_ENABLE_INJECT`，可注入 bit 翻转测试校验定位：

```bash
# 编译
cmake -B build -DDIAG_ENABLE_INJECT=ON && cmake --build build

# --inject <轮次>:<绝对bit位置>，每个注入只在指定轮次生效一次，可多个
./urma_diag ... --inject 0:3 --inject 1:100 --inject 5:8193
```

预期：指定轮次报告对应 bit 位置错误（`bit_pos` 等于注入的绝对位置），退出码 2。
