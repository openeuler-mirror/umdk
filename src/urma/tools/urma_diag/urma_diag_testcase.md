# urma_diag 测试用例设计

> 本文档从测试人员角度，覆盖功能、码型、故障注入、参数组合、边界、异常、可靠性七类用例。
> 每个用例给出：用例 ID、测试目的、前置条件、测试步骤、预期结果、优先级。

## 一、测试概述

### 1.1 测试对象

`urma_diag`：基于 URMA 的诊断工具，在 write/read 打流的同时完成内存完整性校验、bit 级错误定位、带宽统计。

### 1.2 测试环境

| 项 | 要求 |
|----|------|
| 硬件 | 两台（或单机回环）带 UB 设备（如 udmac0d1e2）的机器 |
| 软件 | 已编译 `urma_diag`；插桩用例需 `-DDIAG_ENABLE_INJECT` 编译 |
| 角色 | server 端（不带 `-S`）、client 端（带 `-S <server_ip>`） |

### 1.3 测试约定

1. **启动顺序**：先启动 server（后台），再启动 client；
2. **结果观察**：校验结果和带宽统计统一在 **client 端**输出（write 模式 server 校验后结果经控制面传给 client）；
3. **退出码**：
   - `0` = 全部轮次通过
   - `1` = 前置错误 / 超时 / 参数错误
   - `2` = 存在 bit 校验错误
4. **成功输出**：每轮 `N: success!`；
5. **失败输出**（每轮两行）：
   ```
   <round>: <bit_pos_0 bit_pos_1 ...>     # 出错 bit 位置
   <round>: <bit错误总数>[ (truncated)]    # bit 翻转总数，截断标记
   ```
   全部轮次后有失败时追加汇总：`urma_diag: X/Y rounds passed, Z failed round(s), W bit error(s)`。

### 1.4 通用前置条件

- 双端设备名、`--eid_idx`、建链参数（`--tp_aware`/`--ctp`/`--enable_ipv6`）已按环境配置；
- 默认基本参数：`--eid_idx 0 --tp_aware --ctp --enable_ipv6`；
- server 命令不带 `-S`，client 命令带 `-S <server_ip>`。

---

## 二、功能测试用例

### 2.1 典型场景（三个原始场景）

| 用例ID | 用例名称 | 测试目的 | 测试步骤 | 预期结果 | 优先级 |
|--------|---------|---------|---------|---------|--------|
| TC-001 | 场景1 write 大包单jetty | 验证 write 基本链路 + 256MiB 大包传输 + 校验 | server/client 各：`--op write -l 4 -J 1 -s 256M -n 4 --pattern_index 1` | client 输出 4 轮 `N: success!` + 带宽统计，退出码 0 | P0 |
| TC-002 | 场景1 read 大包单jetty | 验证 read 基本链路 | `--op read -l 4 -J 1 -s 256M -n 4 --pattern_index 1` | 同上，退出码 0 | P0 |
| TC-003 | 场景2 write 多jetty | 验证单进程多 jetty（9 个）+ 独立 buffer | `--op write -l 4 -J 9 -s 16M -n 1000 --seg_pre_jetty --pattern_index 1` | 1000 轮 `N: success!`，退出码 0 | P0 |
| TC-004 | 场景2 read 多jetty | 验证 read 多 jetty | `--op read -l 4 -J 9 -s 16M -n 1000 --seg_pre_jetty --pattern_index 2` | 同上，退出码 0 | P0 |
| TC-005 | 场景3 多打一 | 验证 9 client → 1 server | server `--pair_num 9`；9 client 各 `--pair_num 1`（`--seg_pre_jetty`） | 所有 client 退出码 0，各输出 success | P0 |
| TC-006 | 场景3 1打多 | 验证 1 client → 9 server | 9 server 各 `--pair_num 1 -P 21115+i`；1 client `--pair_num 9` | client 退出码 0 | P1 |
| TC-007 | 场景3 9打9 | 验证 9×9 全连接 | 两端各 `--pair_num 9`，server `-P 21115+i` | 所有 client 退出码 0 | P1 |

> 场景 2/3 必须 `--seg_pre_jetty`（多 jetty 各自独立 buffer）。

### 2.2 码型校验

| 用例ID | 用例名称 | 测试目的 | 测试步骤 | 预期结果 | 优先级 |
|--------|---------|---------|---------|---------|--------|
| TC-008 | 码型1（三角波） | 验证 4KiB 码型 A 填充+校验一致 | `--pattern_index 1` | 0 错误，退出码 0 | P0 |
| TC-009 | 码型2（滑动窗口） | 验证 4KiB 码型 B 填充+校验一致 | `--pattern_index 2` | 0 错误，退出码 0 | P0 |
| TC-010 | 码型3（PRBS31） | 验证连续 LFSR 完整周期 + seed | `--pattern_index 3 --pattern_seed 12345` | 0 错误；不同 seed 序列不同 | P0 |
| TC-011 | 码型4（自定义字符串） | 验证字符串循环填充 | `--pattern_index 4 --pattern_str AB` | 0 错误，退出码 0 | P1 |
| TC-012 | 码型3 跨4KiB不重复 | 验证 PRBS31 非 4KiB 截断 | `--pattern_index 3 --pattern_seed 7 -s 64M` | 第 4096 字节处内容与 0 处不同（连续 LFSR） | P1 |

### 2.3 输出与退出码

| 用例ID | 用例名称 | 测试目的 | 测试步骤 | 预期结果 | 优先级 |
|--------|---------|---------|---------|---------|--------|
| TC-013 | 成功输出格式 | 验证 success + 带宽统计 | 正常 write/read | 每轮 `N: success!` + client 带宽统计（BW peak/avg/MsgRate） | P0 |
| TC-014 | 失败输出格式 | 验证两行失败输出 + 汇总 + 退出码2 | `--inject 0:3`（插桩） | `0:3` + `0:1` + `urma_diag: 0/1 rounds passed, 1 failed round(s), 1 bit error(s)`，退出码 2 | P0 |
| TC-015 | 50bit截断 | 验证 >50 错误截断 + truncated | 注入 >50 个 bit 错误 | 第 2 行 `50 (truncated)`，只记录 50 个位置 | P1 |

---

## 三、故障注入测试用例（需 `-DDIAG_ENABLE_INJECT` 编译）

`--inject <轮次>:<绝对bit位置>`，每个注入只在指定轮次生效一次，可多个。

| 用例ID | 用例名称 | 测试目的 | 测试步骤 | 预期结果 | 优先级 |
|--------|---------|---------|---------|---------|--------|
| TC-016 | 单bit注入定位 | 验证注入 bit 3 能被精确定位 | `--inject 0:3`（第0轮翻转bit3） | 第0轮输出 `0:3` + `0:1`，退出码 2 | P0 |
| TC-017 | 多位置注入 | 验证同一轮多位置注入 | `--inject 0:3 --inject 0:100` | 第0轮输出两个位置 3、100，总数 2 | P0 |
| TC-018 | 指定轮次注入 | 验证只在指定轮生效一次 | `--inject 1:3 -n 3` | 仅第1轮报 `1:3`，第0/2轮 success | P0 |
| TC-019 | 跨jetty注入 | 验证绝对bit位置跨jetty映射 | 多jetty + 注入 `0:<超过单jetty bit数的位置>` | 正确定位到对应 jetty 的 bit 位置 | P1 |
| TC-020 | 注入+截断 | 验证注入超50个截断 | 注入 >50 个位置 | `(truncated)` 标记，退出码 2 | P1 |

---

## 四、参数组合测试用例

| 用例ID | 用例名称 | 测试步骤（关键参数） | 预期结果 | 优先级 |
|--------|---------|--------------------|---------|--------|
| TC-021 | sge_num=4 | `--sge_num 4`（size 须整除 4） | 每个 WR 拆 4 SGE，校验通过，退出码 0 | P1 |
| TC-022 | sge_num 非法 | `--sge_num 3 -s 16M`（16M 不整除 3） | 参数校验报错，退出码 1 | P2 |
| TC-023 | trans_mode=RM | `-p 0` | 通过，退出码 0 | P1 |
| TC-024 | trans_mode=RC | `-p 1` | 通过，退出码 0 | P1 |
| TC-025 | trans_mode=UM | `-p 2` | 参数校验拒绝，退出码 1 | P2 |
| TC-026 | warm_up 预热 | `-w` | 预热轮不计入统计，正式轮 success | P2 |
| TC-027 | bw_unit 单位 | `--bw_unit KiB/MiB/GiB/KB/MB/GB` | 带宽统计单位正确 | P2 |
| TC-028 | jfc_inline | `-c` | 通过 | P2 |
| TC-029 | use_jfce 事件模式 | `-e` | 事件 wait/ack/rearm，通过 | P2 |
| TC-030 | lock_free 无锁 | `-L` | 通过 | P2 |
| TC-031 | share_jfr 共享 | `-j true`（UB 设备默认强制） | 通过 | P1 |
| TC-032 | jettys_pre_jfr | `--jettys_pre_jfr <n>`（须整除 jetty） | 通过 | P2 |
| TC-033 | rate_limit 限速 | `--rate_limit <Gbps>` | 限速生效，带宽不超过限速 | P2 |
| TC-034 | hugepage 大页 | `--hugepage_size 2MB` | 大页分配成功，通过 | P2 |
| TC-035 | tp_aware | `--tp_aware` | TP 感知建链，通过 | P1 |
| TC-036 | ctp | `--ctp` | CTP 建链，通过 | P1 |
| TC-037 | uboe | `-u --sip <ip> --dip <ip>` | UBoE 建链，通过 | P2 |
| TC-038 | enable_ipv6 | `--enable_ipv6 -S <ipv6地址>` | IPv6 控制面，通过 | P1 |

---

## 五、边界测试用例

| 用例ID | 用例名称 | 测试步骤 | 预期结果 | 优先级 |
|--------|---------|---------|---------|--------|
| TC-039 | 大包传输 | `-s 256M -l 4 -J 1`（=1GiB） | 通过，退出码 0 | P1 |
| TC-041 | 最小size | `-s 1 -l 1` | 通过（或按 4 字节对齐约束） | P2 |
| TC-042 | 非4K整数倍size | `-s 5000` | 残缺周期正确填充+校验 | P1 |
| TC-043 | 非4字节对齐size | `-s 3` | 尾部按字节校验（当前实现按 l×size 整段） | P2 |
| TC-044 | 最大jetty | `-J <设备最大jetty>` | 通过或达设备上限报错 | P2 |
| TC-045 | 最大l | `-l <jfs_depth>` | 通过（l ≤ jfs_depth） | P2 |
| TC-046 | l 超 jfs_depth | `-l 200`（>jfs_depth=128） | 参数校验报错 | P2 |
---

## 六、异常测试用例

| 用例ID | 用例名称 | 测试步骤 | 预期结果 | 优先级 |
|--------|---------|---------|---------|--------|
| TC-047 | 缺设备名 | 不带 `-d` | 参数校验报错 `missing required -d`，退出码 1 | P0 |
| TC-048 | 非法op | `--op send` | 报错 `invalid --op`，退出码 1 | P1 |
| TC-049 | 非法pattern_index | `--pattern_index 5` | 报错 `pattern_index must be 1..4`，退出码 1 | P1 |
| TC-050 | pattern4缺str | `--pattern_index 4`（无 `--pattern_str`） | 报错 requires --pattern_str，退出码 1 | P1 |
| TC-051 | 设备不存在 | `-d 不存在的设备` | `get device failed`，退出码 1 | P1 |
| TC-052 | 对端未启动 | client 连不存在的 server | `connect failed`，退出码 1 | P1 |
| TC-053 | 对端中途退出 | 运行中 Ctrl-C 杀对端 | 本端检测断链，正常退出（退出码 1） | P1 |
| TC-054 | 双端参数不一致 | server/client size 或 l 不同 | 握手/配置交换报错，退出码 1 | P1 |
| TC-055 | 双端码型不一致 | 两端 pattern_index 不同 | 配置交换报错（Hard 字段不一致） | P1 |
| TC-056 | 端口冲突 | 多进程用相同 server 端口 | 后启动者 listen/bind 失败报错 | P2 |

---

## 七、可靠性测试用例

| 用例ID | 用例名称 | 测试步骤 | 预期结果 | 优先级 |
|--------|---------|---------|---------|--------|
| TC-057 | 长时间运行 | `-n 10000`（大轮次） | 全程无 RNR/超时，正常完成 | P1 |
| TC-058 | Ctrl-C 中断 | 运行中 Ctrl-C | 本端通知对端退出，双端正常收尾 | P1 |
| TC-059 | 持续校验（多轮错误） | `--inject 0:3 -n 100`（每轮第0轮错？实际仅0轮） | 失败轮不中断后续轮，汇总正确 | P1 |
| TC-060 | 断链重连 | server 崩溃后重启，client 重跑 | client 重新连接成功 | P2 |

---

## 八、测试脚本说明

配套自动化脚本 `diag_test_suite.sh`，用法：

```bash
chmod +x diag_test_suite.sh
./diag_test_suite.sh <dev_name> <server_ip>
# 覆盖：典型场景(3拓扑) + 参数组合 + 插桩，共18个用例
# 基本参数默认 --eid_idx 0 --tp_aware --ctp --enable_ipv6，可用 BASE_ARGS 覆盖
```

脚本每个用例自动启动 server + client，校验 client 退出码 + grep 关键输出。

---

## 九、附录：退出码速查

| 退出码 | 含义 | 常见场景 |
|--------|------|---------|
| 0 | 全部通过 | 正常 write/read 无 bit 错误 |
| 1 | 前置/参数/超时错误 | 缺 -d、非法参数、connect 失败、poll 超时 |
| 2 | 存在 bit 校验错误 | --inject 注入、真实 bit 翻转 |

## 十、用例优先级统计

| 优先级 | 数量 | 说明 |
|--------|------|------|
| P0 | 约 18 | 核心功能、典型场景、基本注入 |
| P1 | 约 20 | 多打多拓扑、码型、重要参数、边界 |
| P2 | 约 22 | 可选参数、异常边界、可靠性 |

> 建议测试顺序：先 P0 冒烟 → P1 功能覆盖 → P2 补充覆盖。