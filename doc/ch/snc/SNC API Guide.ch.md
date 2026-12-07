# SncService 接口文档

- 类路径：`com.huawei.umdk.snc.SncService`
- 说明：SNC（Supernode Network Controller）对外服务类，`public` 方法均为外部接口。

## 1. 接口

| 接口函数 | 简介 | 入参和返回值 |
| --- | --- | --- |
| `void init(SNCConfig config)` | 初始化 SNC：创建存储与各内部服务，注册日志回调，状态置为 `READY` | 入参：`config`（初始化配置，可为 `null`）<br>返回：无 |
| `void uninit()` | 释放资源：清空 SuperNode 存储并置空内部服务，状态置为 `UNINIT` | 入参：无<br>返回：无 |
| `void setSuperNode(SuperNode superNode)` | 导入（或整体替换）一个 SuperNode，成功后状态置为 `DATAREADY` | 入参：`superNode`（超节点拓扑对象）<br>返回：无 |
| `void addNpuDevices(String superNodeName, List<NpuDevice> devices)` | 向指定 SuperNode 追加 NPU 设备 | 入参：`superNodeName`（目标超节点名称）、`devices`（待追加的 NPU 设备列表）<br>返回：无 |
| `void addSwDevices(String superNodeName, List<SwDevice> devices)` | 向指定 SuperNode 追加交换机设备 | 入参：`superNodeName`（目标超节点名称）、`devices`（待追加的交换机设备列表）<br>返回：无 |
| `void removeDevices(String superNodeName, List<String> deviceNames)` | 从指定 SuperNode 删除设备 | 入参：`superNodeName`（目标超节点名称）、`deviceNames`（待删除的设备名列表）<br>返回：无 |
| `void addRoutingEntries(String superNodeName, String deviceName, Integer chipIndex, List<RoutingEntry> entries)` | 为指定设备的指定芯片追加路由条目 | 入参：`superNodeName`（目标超节点名称）、`deviceName`（目标设备名）、`chipIndex`（芯片索引）、`entries`（待追加的路由条目列表）<br>返回：无 |
| `void removeRoutingEntries(String superNodeName, String deviceName, Integer chipIndex, List<RoutePrefix> prefixes)` | 删除指定设备指定芯片上的路由前缀 | 入参：`superNodeName`（目标超节点名称）、`deviceName`（目标设备名）、`chipIndex`（芯片索引）、`prefixes`（待删除的路由前缀列表）<br>返回：无 |
| `SuperNode getSuperNode(String name)` | 按名称查询 SuperNode | 入参：`name`（超节点名称）<br>返回：`SuperNode`（不存在时为 `null`） |
| `void removeSuperNode(String name)` | 按名称删除 SuperNode；若无剩余 SuperNode，状态回退为 `READY` | 入参：`name`（超节点名称）<br>返回：无 |
| `PathPlanResult planPath(PathPlanRequest request)` | 端到端路径规划（单条 NPU 端口到 NPU 端口路径），要求状态为 `DATAREADY` | 入参：`request`（路径规划请求）<br>返回：`PathPlanResult` |
| `CoveragePathsResult planPathsCoverage(CoveragePathsRequest request)` | 覆盖路径规划（覆盖范围：L1SW↔L2SW 出端口），要求状态为 `DATAREADY` | 入参：`request`（覆盖路径规划请求）<br>返回：`CoveragePathsResult` |
| `CoveragePathsResult planPathsCoverageEx(CoveragePathsRequest request)` | 扩展覆盖路径规划（覆盖范围：NPU↔L1SW + L1SW↔L2SW 出端口，NPU→L1SW 出端口按 `(DstCNA, jettyId)` 二元组哈希选择），要求状态为 `DATAREADY` | 入参：`request`（扩展覆盖路径规划请求）<br>返回：`CoveragePathsResult` |
| `Map<String, Map<String, RoutingEntry>> makeRoutes(SuperNode superNode, String superNodeType)` | 按超节点类型加载拓扑模板，计算并实例化全网路由表 | 入参：`superNode`（超节点拓扑对象）、`superNodeType`（超节点类型字符串）<br>返回：`Map<String, Map<String, RoutingEntry>>` |
| `void notifyLinkEvent(SuperNode supernode, Map<String, Map<String, RoutingEntry>> routeMap, LinkEvent event)` | 通知链路 up/down 事件：更新端口链路状态并触发被动路由收敛 | 入参：`supernode`（超节点拓扑对象）、`routeMap`（`makeRoutes` 生成的路由表）、`event`（链路 up/down 事件）<br>返回：无 |
| `ConvergedRouteResult routeConvergence(SuperNode supernode, DrainEvent event)` | 主动切流（路由收敛）：按 `event.eventType` 分发到设备切流或链路切流 | 入参：`supernode`（超节点拓扑对象）、`event`（切流事件）<br>返回：`ConvergedRouteResult` |

---

## 2. 参数详解

> 「字段」列格式为「类型 字段名」。

### 2.1 SNCConfig

初始化配置。

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- |------| --- | --- |
| `LogCallback logCallback` | 可选   | `LogCallback` 实例或 `null` | 日志回调；为 `null` 时不注册回调，日志静默 |
| `int hashFunc` | 可选   | [0, 0xEFFFFFFF]，默认 `1` | `ubswitch_Hash_ecmp` 原生哈希函数选择器，透传给原生哈希计算的 `hashFunc` |
| `int fixedDataUdpPort` | 可选   | [0, 0xEFFFFFFF]，默认 `0` | 覆盖规划 ECMP 哈希使用的固定 UDP 源端口；`0` 表示不参与（二元组哈希时无影响） |
| `int fixedAckUdpPort` | 可选   | [0, 0xEFFFFFFF]，默认 `0` | 覆盖规划 ECMP 哈希使用的固定 UDP 目的端口；`0` 表示不参与（二元组哈希时无影响） |
| `HashTuple hashTuple` | 可选   | `HashTuple` 枚举，默认 `TWO` | 覆盖规划传给原生哈希的元组宽度 |
| `int dieHashFunctionSelect` | 可选   | [0, 0xEFFFFFFF]，默认 `0` | `ubswitch_Hash_dieEcmp`（NPU→L1SW 上行选路）原生哈希函数选择器；`0`（及 `1`）为 CRC-8/ATM，其它值为保留值，原生库当前返回 `-1` |

### 2.2 LogCallback（接口）

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `void log(LogLevel level, String msg)` | 必选 | `level`：`DEBUG` / `INFO` / `WARN` / `ERROR`；`msg`：日志内容 | 日志回调方法，`level` 为日志级别 |

### 2.3 HashTuple（枚举）

| 枚举值 | 取值 | 描述 |
| --- | --- | --- |
| `TWO` | 2 | 二元组 `(dip, sip)`，其余元组成员取 `0`（默认） |
| `THREE` | 3 | 三元组 `(dip, sip, sport)` |
| `FOUR` | 4 | 四元组 `(dip, sip, sport, dport)` |
| `FIVE` | 5 | 五元组 `(dip, sip, sport, dport, protocol)` |

### 2.4 SuperNode

超节点拓扑根对象。

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `String name` | 必选 | 非空字符串 | 超节点名称，供 `getSuperNode` / `removeSuperNode` / `PathPlanRequest.superNodeName` 等引用 |
| `String version` | 必选 | 字符串 | 超节点版本号 |
| `Map<String, NpuDevice> npuDevices` | 必选 | key 必须等于 `NpuDevice.deviceName` | NPU 设备集合；`routeConvergence` 要求 NPU 与交换机集合均非空 |
| `Map<String, SwDevice> swDevices` | 必选 | key 必须等于 `SwDevice.deviceName` | 交换机设备集合；`routeConvergence` 要求 NPU 与交换机集合均非空 |

### 2.5 DeviceEntity（`NpuDevice` / `SwDevice` 公共字段，抽象类）

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `String deviceName` | 必选 | 非空字符串 | 设备名；在 `SuperNode` 的设备 Map 中作为 key 时必须与之一致 |
| `MgmtInfo mgmtInfo` | 必选 | `MgmtInfo` | 设备管理面信息 |
| `String rack` | 必选 | 字符串，需包含数字（如 `rack01`） | 机框标识；`makeRoutes` 会从中提取机框号，无法提取时抛 `IllegalArgumentException` |

### 2.6 MgmtInfo

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `String ip` | 必选 | 字符串 | 管理面 IP |
| `Integer port` | 必选 | [0, 0xEFFFFFFF] | 管理面端口 |
| `String username` | 必选 | 字符串 | 登录用户名 |
| `String password` | 必选 | 字符串 | 登录密码 |

### 2.7 NpuDevice（继承 `DeviceEntity`）

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `Map<Integer, NpuForwardingChip> forwardingChips` | 必选 | key 等于 `chipIndex` | NPU 转发芯片集合，不能为空 |
| `String osName` | 必选 | 字符串 | 操作系统名称 |
| `String osIp` | 必选 | 字符串 | 操作系统 IP |
| `Integer boardId` | 必选 | [0, 0xEFFFFFFF] | 单板 ID，参与 NPU 路由模板标签匹配 |
| `Integer moduleId` | 必选 | [0, 0xEFFFFFFF] | 模块 ID |
| `Integer boardIndex` | 必选 | [0, 0xEFFFFFFF] | 单板内索引，参与 NPU 路由模板标签匹配 |

### 2.8 NpuForwardingChip（继承 `ForwardingChip`）

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `Integer chipIndex` | 必选 | [0, 0xEFFFFFFF] | 芯片索引（继承字段），作为 `forwardingChips` 的 key |
| `RoutingTable routingTable` | 必选 | `RoutingTable` | 芯片路由表（继承字段），不参与相等性比较 |
| `Map<String, NpuPortEntity> ports` | 必选 | key 等于 `portName` | 物理端口集合，不能为空 |
| `Map<String, LogicPortEntity> logicPorts` | 必选 | `Map<String, LogicPortEntity>` | 逻辑端口集合 |

### 2.9 NpuPortEntity（继承 `PortEntity`）

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `String eid` | 必选 | 字符串 | 端口 EID |
| `String upi` | 必选 | 字符串 | 端口 UPI |
| `Integer jettyId` | 必选 | 整数 `[32, 1023]`，或 `null` | 端口 jetty id，作为 NPU→L1SW 出端口选择哈希 `(DstCNA, jettyId)` 的熵；同一 NPU 设备内需唯一；未提供时为 `null` |

### 2.10 LogicPortEntity

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `String portName` | 必选 | 字符串 | 逻辑端口名 |
| `String cna` | 必选 | 字符串 | 逻辑端口 CNA |
| `String eid` | 必选 | 字符串 | 逻辑端口 EID |
| `List<String> ports` | 必选 | `List<String>` | 组成该逻辑端口的物理端口名列表 |

### 2.11 SwDevice（继承 `DeviceEntity`）

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `Map<Integer, SwForwardingChip> forwardingChips` | 必选 | key 等于 `chipIndex` | 交换机转发芯片集合，不能为空 |
| `SwitchLevel switchLevel` | 必选 | `L1` / `L2` | 交换机层级，决定使用的路由模板标签 |
| `Integer index` | 必选 | [0, 0xEFFFFFFF] | 交换机索引，参与 L1/L2 路由模板标签匹配 |

### 2.12 SwForwardingChip（继承 `ForwardingChip`）

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `Integer chipIndex` | 必选 | [0, 0xEFFFFFFF] | 芯片索引（继承字段），作为 `forwardingChips` 的 key |
| `RoutingTable routingTable` | 必选 | `RoutingTable` | 芯片路由表（继承字段） |
| `Map<String, SwPortEntity> ports` | 必选 | key 等于 `portName` | 端口集合，不能为空 |

### 2.13 SwPortEntity（继承 `PortEntity`）

无额外字段，字段见 2.16。

### 2.14 ForwardingChip（抽象基类）

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `Integer chipIndex` | 必选 | [0, 0xEFFFFFFF] | 芯片索引 |
| `RoutingTable routingTable` | 必选 | `RoutingTable` | 芯片路由表 |

### 2.15 RoutingTable

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `String deviceName` | 必选 | 字符串 | 路由表所属设备名 |
| `Integer chipIndex` | 必选 | [0, 0xEFFFFFFF] | 路由表所属芯片索引 |
| `Map<RoutePrefix, RoutingEntry> routes` | 必选 | `Map<RoutePrefix, RoutingEntry>` | 前缀到路由条目的映射 |
| `List<Integer> maskLengths` | 必选 | `List<Integer>` | 该路由表涉及的掩码长度集合 |

### 2.16 PortEntity（`NpuPortEntity` / `SwPortEntity` 公共字段，抽象类）

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `String portName` | 必选 | 非空字符串 | 端口名；作为 `ports` 的 key 时必须与之一致 |
| `Integer id` | 必选 | [0, 0xEFFFFFFF] | 端口数值 ID |
| `Integer chipIndex` | 必选 | [0, 0xEFFFFFFF] | 端口所属芯片索引 |
| `String remoteDevice` | 必选 | 非空字符串 | 对端设备名 |
| `String remotePort` | 必选 | 非空字符串 | 对端端口名 |
| `String cna` | 必选 | 字符串 | 端口 CNA 地址 |
| `String linkStatus` | 必选 | `"up"` / `"down"`，默认 `"up"` | 链路状态 |
| `String updateAt` | 必选 | 字符串（由调用方定义格式） | 链路状态最近更新时间，取自 `LinkEvent.eventTime` |
| `boolean drained` | 必选 | `true` / `false`，默认 `false` | 链路切流标记：`true` 表示该链路已切流 |

### 2.17 RoutePrefix

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `String dstAddress` | 必选 | 点分十进制 IPv4 字符串，如 `192.168.0.0` | 目的地址 |
| `Integer maskLength` | 必选 | 整数，`0`~`32` | 掩码长度 |

### 2.18 RoutingEntry

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `RoutePrefix prefix` | 必选 | `RoutePrefix` | 路由前缀 |
| `Map<String, OutPortInfo> outPortInfos` | 必选 | key 为出端口名；默认空 `LinkedHashMap` | 出端口信息集合；内部强制使用 `LinkedHashMap` 以保持插入顺序 |
| `boolean reachable` | 必选 | `true` / `false`，默认 `true` | 路由是否可达：存在 `convergedFlag == 0` 的出端口即为可达 |

### 2.19 OutPortInfo

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `String portName` | 必选 | 字符串 | 出端口名 |
| `String nextHop` | 必选 | 字符串 | 下一跳地址 |
| `Integer preference` | 必选 | [0, 0xEFFFFFFF] | 路由优先级 |
| `Integer tag` | 必选 | [0, 0xEFFFFFFF] | 路由标记 |
| `String protocol` | 必选 | 字符串 | 路由协议 |
| `int convergedFlag` | 必选 | 整数位掩码，默认 `0` | 收敛标记：`0` 表示未收敛（可转发）；`1`（`FLAG_PASSIVE_CONVERRGED`，bit0）表示被动收敛；`2`（`FLAG_ACTIVE_CONVERRGED`，bit1）表示主动收敛；`3` 表示两者叠加。非 `0` 即不再用于转发 |

### 2.20 PathPlanRequest

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `String superNodeName` | 必选 | 非空字符串 | 目标超节点名称，必须已通过 `setSuperNode` 导入 |
| `String srcDevice` | 必选 | 非空字符串 | 源设备名（NPU） |
| `String destDevice` | 必选 | 非空字符串 | 目的设备名（NPU） |
| `String srcPort` | 必选 | 非空字符串 | 源端口名 |
| `String destPort` | 必选 | 非空字符串 | 目的端口名 |
| `LinkedHashMap<String, String> interDevices` | 必选 | key 为中间设备名，value 为中间设备上使用的端口名（可为 `null`，表示自动选择） | 中间设备列表，按拓扑顺序插入；为空或 `null` 时按直连路径校验 |

### 2.21 PathPlanResult

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `String srcEid` | 必选 | 字符串 | 源端口 EID（成功时填充） |
| `String dstEid` | 必选 | 字符串 | 目的端口 EID（成功时填充） |
| `PathInfo path` | 必选 | `PathInfo` | 路径明细（成功时填充） |
| `PlanStatus status` | 必选 | `PlanStatus` 枚举 | 规划结果状态 |
| `String errorMessage` | 必选 | 字符串 | 失败原因描述 |
| `int ackUdpSrcPort` | 必选 | [0, 0xEFFFFFFF]，默认 `0` | ACK 方向 UDP 源端口（由内部引擎按需填充） |
| `int dataUdpSrcPort` | 必选 | [0, 0xEFFFFFFF]，默认 `0` | 数据方向 UDP 源端口（由内部引擎按需填充） |
| `boolean spray` | 必选 | `true` / `false`，默认 `false` | 是否多路径喷洒标记 |

### 2.22 PlanStatus（枚举）

| 枚举值 | `code` | `message` | 描述 |
| --- | --- | --- | --- |
| `SUCCESS` | 0 | success | 规划成功 |
| `SRC_INFO_ERR` | 1003 | src info error | 源端信息错误 |
| `DST_INFO_ERR` | 1004 | dst info error | 目的端信息错误 |
| `TOPO_INCOMPLETE` | 1007 | topo incomplete | 拓扑不完整 |
| `TOPO_CONNECTION_ERROR` | 1008 | topo connection error | 拓扑连接错误 |
| `TOPO_CONNECTION_NOT_FOUND` | 1009 | topo connection not found | 未找到拓扑连接 |
| `ROUTE_NOT_REACHABLE` | 1010 | route not reachable | 路由不可达 |
| `COVERAGE_INCOMPLETE` | 1011 | coverage incomplete | 覆盖不完整 |
| `TOPO_NOT_FOUND` | 1012 | topo not found | 未找到拓扑 |
| `SRC_AND_DST_MUST_BE_NPU` | 3002 | src and dst must be npu | 源与目的必须均为 NPU |
| `UPI_MISMATCH` | 3003 | upi mismatch | UPI 不匹配 |

### 2.23 PathInfo

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `List<HopInfo> hops` | 必选 | `List<HopInfo>` | 路径逐跳明细（按转发方向排列） |

### 2.24 HopInfo

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `String deviceName` | 必选 | 字符串 | 该跳设备名 |
| `String inPort` | 必选 | 字符串 | 入端口名；首跳为 `null` |
| `String outPort` | 必选 | 字符串 | 出端口名；末跳为 `null` |
| `boolean multiPath` | 必选 | `true` / `false`，默认 `false` | 该跳是否多路径 |
| `String deviceType` | 必选 | `"NPU"` / `"SW"` | 该跳设备类型字符串 |

### 2.25 CoveragePathsRequest

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `String superNodeName` | 必选 | 非空字符串 | 目标超节点名称 |
| `CoverageRequirement coverageRequirement` | 必选 | `CoverageRequirement` 枚举，`null` 时按 `MIN_COVERAGE` 处理 | 覆盖质量要求 |

### 2.26 CoverageRequirement（枚举）

| 枚举值 | 描述 |
| --- | --- |
| `MIN_COVERAGE` | 每条链路至少被覆盖 1 次（最小覆盖），倾向用尽量少的 EID pair 完成全覆盖 |
| `REDUNDANT` | 每条链路至少被 ≥2 个 EID pair 覆盖，用于 RTT 故障隔离（可用共享同一链路的另一个 pair 作对照） |

### 2.27 CoveragePathsResult

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `PlanStatus status` | 必选 | `PlanStatus` 枚举 | 规划结果状态 |
| `String errorMessage` | 必选 | 字符串 | 失败原因描述 |
| `List<CoveredEidPair> eidPairs` | 必选 | `List<CoveredEidPair>` | 选中的 EID pair 明细 |
| `List<CoverageLink> coverageLinks` | 必选 | `List<CoverageLink>` | 链路覆盖明细 |
| `CoverageStats stats` | 必选 | `CoverageStats` | 聚合覆盖统计 |
| `CoverageLinkScope scope` | 必选 | `L1_L2` / `NPU_L1_L2` | 本次调用的覆盖链路范围：`planPathsCoverage` 为 `L1_L2`，`planPathsCoverageEx` 为 `NPU_L1_L2`，不会为 `null` |
| `Map<CoverageLinkLayer, CoverageLayerStats> layerStats` | 必选 | `Map<CoverageLinkLayer, CoverageLayerStats>` | 按层统计；`planPathsCoverage` 为 `null`，`planPathsCoverageEx` 会填充 |

### 2.28 CoveredEidPair

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `String srcEid` | 必选 | 字符串 | 源 EID |
| `String dstEid` | 必选 | 字符串 | 目的 EID |
| `String srcDevice` | 必选 | 字符串 | 源设备名 |
| `String srcPort` | 必选 | 字符串 | 源端口名 |
| `String srcCna` | 必选 | 字符串 | 源端口 CNA |
| `String dstCna` | 必选 | 字符串 | 目的端口 CNA |
| `String destDevice` | 必选 | 字符串 | 目的设备名 |
| `String destPort` | 必选 | 字符串 | 目的端口名 |
| `List<CoverageLink> coveredLinks` | 必选 | `List<CoverageLink>` | 该 pair 覆盖到的链路列表 |
| `CoveragePathType type` | 必选 | `CROSS_L2` / `LOCAL_L1` / `null` | 该 pair 的路径类型；原接口（`planPathsCoverage`）的结果为 `null` |

### 2.29 CoverageLink

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `String switchDevice` | 必选 | 字符串 | 出端口所属设备名。扩展语义：L1SW↔L2SW 段为交换机设备名，NPU↔L1SW 段为 NPU 设备名 |
| `Integer chipIndex` | 必选 | [0, 0xEFFFFFFF] | 芯片索引 |
| `String outPort` | 必选 | 字符串 | 本端出端口名 |
| `String remoteSwitch` | 必选 | 字符串 | 对端设备名 |
| `String remotePort` | 必选 | 字符串 | 对端端口名 |
| `Integer outPortIndex` | 必选 | [0, 0xEFFFFFFF] | 该出端口在同组出端口中的序号 |
| `Integer totalOutPorts` | 必选 | [0, 0xEFFFFFFF] | 该组出端口总数 |
| `List<CoveredEidPairRef> coveredPairs` | 必选 | `List<CoveredEidPairRef>` | 覆盖该链路的 EID pair 引用列表 |
| `Integer coverCount` | 必选 | [0, 0xEFFFFFFF] | 该链路被覆盖的次数 |
| `String deviceType` | 必选 | `"NPU"` / `"SW"` | 出端口所属设备类型 |
| `CoverageLinkLayer layer` | 必选 | `NPU_L1` / `L1_L2` / `null` | 链路层级；原接口（`planPathsCoverage`）的结果为 `null` |

### 2.30 CoveredEidPairRef

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `String srcEid` | 必选 | 字符串 | 源 EID |
| `String dstEid` | 必选 | 字符串 | 目的 EID |

### 2.31 CoverageStats

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `Integer totalLinks` | 必选 | [0, 0xEFFFFFFF] | 链路总数 |
| `Integer coveredCount` | 必选 | [0, 0xEFFFFFFF] | 被覆盖的链路数 |
| `Double coverageRate` | 必选 | `0`~`1` 的浮点数 | 覆盖率，`coveredCount / totalLinks` |
| `Integer minRepeatCount` | 必选 | [0, 0xEFFFFFFF] | 已覆盖链路的最小覆盖次数 |
| `Integer maxRepeatCount` | 必选 | [0, 0xEFFFFFFF] | 已覆盖链路的最大覆盖次数 |
| `Double avgRepeatCount` | 必选 | 浮点数 | 已覆盖链路的平均覆盖次数 |
| `Double repeatRate` | 必选 | 浮点数 | 冗余率，`(sum(coverCount) - coveredCount) / totalLinks` |
| `Integer uniqueEidCount` | 必选 | [0, 0xEFFFFFFF] | 去重后的 EID 数量 |
| `Integer totalEidAppearances` | 必选 | [0, 0xEFFFFFFF] | EID 出现总次数 |
| `Double eidRepeatRate` | 必选 | 浮点数 | EID 重复率 |
| `Integer eidMinRepeat` | 必选 | [0, 0xEFFFFFFF] | EID 最小重复次数 |
| `Integer eidMaxRepeat` | 必选 | [0, 0xEFFFFFFF] | EID 最大重复次数 |
| `Double eidAvgRepeat` | 必选 | 浮点数 | EID 平均重复次数 |
| `Integer srcEidMinRepeat` | 必选 | [0, 0xEFFFFFFF] | 源 EID 最小重复次数 |
| `Integer srcEidMaxRepeat` | 必选 | [0, 0xEFFFFFFF] | 源 EID 最大重复次数 |
| `Double srcEidAvgRepeat` | 必选 | 浮点数 | 源 EID 平均重复次数 |
| `Integer dstEidMinRepeat` | 必选 | [0, 0xEFFFFFFF] | 目的 EID 最小重复次数 |
| `Integer dstEidMaxRepeat` | 必选 | [0, 0xEFFFFFFF] | 目的 EID 最大重复次数 |
| `Double dstEidAvgRepeat` | 必选 | 浮点数 | 目的 EID 平均重复次数 |
| `Map<String, Integer> npuUsageByChassis` | 必选 | `Map<String, Integer>` | 按机框统计的 NPU 使用次数 |

### 2.32 CoveragePathType（枚举）

| 枚举值 | 描述 |
| --- | --- |
| `CROSS_L2` | 跨 L2 路径：`NPU -> L1SW -> L2SW -> L1SW -> NPU`，覆盖 L1SW↔L2SW 段 |
| `LOCAL_L1` | 域内路径：`NPU -> L1SW -> NPU`（不经过 L2SW），用于补齐 NPU↔L1SW 出端口 |

### 2.33 CoverageLinkScope（枚举）

| 枚举值 | 描述 |
| --- | --- |
| `L1_L2` | 仅 L1SW↔L2SW 出端口（`planPathsCoverage`） |
| `NPU_L1_L2` | NPU↔L1SW 与 L1SW↔L2SW 出端口（`planPathsCoverageEx`） |

### 2.34 CoverageLinkLayer（枚举）

| 枚举值 | 描述 |
| --- | --- |
| `NPU_L1` | NPU↔L1SW 段（NPU 上行出端口，或面向 NPU 的 L1SW 出端口） |
| `L1_L2` | L1SW↔L2SW 段 |

### 2.35 CoverageLayerStats

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `Integer totalLinks` | 必选 | [0, 0xEFFFFFFF] | 该层链路总数 |
| `Integer coveredCount` | 必选 | [0, 0xEFFFFFFF] | 该层被覆盖链路数 |
| `Double coverageRate` | 必选 | `0`~`1` 的浮点数 | 该层覆盖率，`coveredCount / totalLinks` |
| `Integer minRepeatCount` | 必选 | [0, 0xEFFFFFFF] | 该层已覆盖链路的最小覆盖次数 |
| `Integer maxRepeatCount` | 必选 | [0, 0xEFFFFFFF] | 该层已覆盖链路的最大覆盖次数 |
| `Double avgRepeatCount` | 必选 | 浮点数 | 该层已覆盖链路的平均覆盖次数 |
| `Double repeatRate` | 必选 | 浮点数 | 该层冗余率，`(sum(coverCount) - coveredCount) / totalLinks` |

### 2.36 LinkEvent

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `String deviceName` | 必选 | 非空字符串 | 设备名（SuperNode 内的设备名） |
| `String portName` | 必选 | 非空字符串，且必须存在于该设备上 | 端口名 |
| `String eventType` | 必选 | `"up"` / `"down"`（`LINK_STATUS_UP` / `LINK_STATUS_DOWN`） | 链路事件类型 |
| `String eventTime` | 必选 | 字符串（格式由调用方定义） | 事件时间戳，会写入端口的 `updateAt` |

### 2.37 DrainEvent

切流事件，设备切流与链路切流共用，由 `eventType` 区分。

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `String action` | 必选 | `"disable"`（`ACTION_DISABLE`）/ `"enable"`（`ACTION_ENABLE`） | 切流动作：`disable` 表示流量切走，`enable` 表示流量恢复 |
| `String eventType` | 必选 | `"device"`（`EVENT_TYPE_DEVICE`）/ `"link"`（`EVENT_TYPE_LINK`） | 事件类型：`device` 为设备切流，`link` 为链路切流 |
| `String deviceName` | 必选 | 非空字符串 | 设备名；设备切流时必须是交换机（NPU 不支持设备切流） |
| `Set<String> portNames` | 必选 | 元素非空；设备切流时为 `null` | 链路切流的本端端口集合，天然无重复；所有端口的对端必须属于同一台设备 |

约束说明：

- 设备切流：`eventType=device` 且 `portNames` 为空；仅支持交换机设备，非交换机设备抛 `IllegalArgumentException`。
- 链路切流：`eventType=link` 且 `portNames` 非空；对端设备/端口由 SuperNode 拓扑查询得到；若各端口对端不是同一设备则抛 `IllegalArgumentException`。
- `routeConvergence` 还会校验 SuperNode 拓扑完整性：至少各有一个 NPU 与交换机；每个设备的 `forwardingChips` 非空；每个芯片的 `ports` 非空；每个端口的 `remoteDevice` / `remotePort` 非空；设备 Map 的 key 必须等于 `deviceName`，芯片 Map 的 key 必须等于 `chipIndex`，端口 Map 的 key 必须等于 `portName`。

### 2.38 ConvergedRouteResult

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `Map<String, ConvergedNodeRoute> routeMap` | 必选 | key 为设备名；无受影响路由时为空 Map | 本次切流中受影响设备的路由明细集合；空 Map 不算失败 |

### 2.39 ConvergedNodeRoute

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `String deviceName` | 必选 | 字符串 | 设备名 |
| `String action` | 必选 | `"enable"` / `"disable"` | 本次切流动作，与传入的 `DrainEvent.action` 一致 |
| `Map<String, ConvergedPrefix> portPrefixes` | 必选 | key 为出接口名，默认空 `LinkedHashMap` | 各出接口被收敛/恢复的前缀明细 |

### 2.40 ConvergedPrefix

| 字段 | 是否可选 | 取值范围 | 描述 |
| --- | --- | --- | --- |
| `boolean allConverged` | 必选 | `true` / `false`，默认 `false` | 该出接口上的全部路由是否均已收敛；为 `true` 时 `routePrefixes` 会被清空 |
| `Set<RoutePrefix> routePrefixes` | 必选 | `Set<RoutePrefix>`，默认空集合 | 该出接口上受影响的 CNA 地址前缀集合 |

### 2.41 SuperNodeType

`makeRoutes` 的 `superNodeType` 取值（`SuperNodeType.value`）：

| 枚举值 | 字符串取值 | 描述 |
| --- | --- | --- |
| `ATLAS950_GALAXY_RACK32_SUPERNODE_128` | `atlas950_galaxy_rack32_supernode_128` | 128 NPU 超节点模板，会实例化 `..._supernode_128` 与 `..._of_128` 两套模板路由 |
| `ATLAS950_GALAXY_RACK32_SUPERNODE_512` | `atlas950_galaxy_rack32_supernode_512` | 512 NPU 超节点模板，会实例化 `..._supernode_512` 与 `..._of_512` 两套模板路由 |

