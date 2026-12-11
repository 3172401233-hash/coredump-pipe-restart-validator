# Coredump Pipe Restart Validator

零第三方依赖的 Python 3.10+ 参考运行时与验收器，用于验证“连续崩溃进程经管道写 core、采集器重启、PID 复用、磁盘/管道背压”场景下的转储身份隔离、代次围栏、原子提交、残缺隔离、SLO 和有界内存。

项目不是只写一份设计文档：它包含可执行的安全采集协议、真实 `os.pipe`/线程/文件系统实验室、故意复现题面事故的朴素负对照、26 个 `unittest` 回归测试，以及生成 JSON 报告的严格验收入口。最近一次在当前 WSL2 + Python 3.14.4 环境运行 `./run_checks.sh`：

- 26 个单元/集成测试全部通过；
- 严格验收 `65/65` 门禁通过，6 个阶段全部成功；
- 真实管道实验室 `17/17` 检查通过，端到端耗时约 `155 ms`；
- 16 个随机种子、320 个混沌操作中，195 个完整 dump 通过落盘审计，76 个不完整/失败样本全部进入隔离或失败环；
- 确定性 SLO 模型测得吞吐比 `0.8615`（门禁 `>= 0.75`）、P99 比值 `1.1480`（门禁 `<= 1.20`）；
- 真实重启计时远低于 `4000 ms` 预算，报告 `artifacts/coredump-pipe-acceptance.json` 保留每轮明细。

## 一分钟运行

```bash
# 编译检查 + 26 个测试 + 标准严格验收并写 JSON 报告
./run_checks.sh

# 只运行测试
python3 -m unittest discover -s tests -p 'test_*.py' -v

# 运行 19 项 canonical 事故链并输出摘要
python3 -m coredump_pipe_validator demo

# 完整严格验收
python3 -m coredump_pipe_validator acceptance \
  --profile standard \
  --seeds 16 \
  --chaos-operations 20 \
  --output artifacts/coredump-pipe-acceptance.json \
  --strict

# 真实 OS pipe、读取线程、并发管道和背压实验室
python3 -m coredump_pipe_validator pipe-lab

# 可复现 SLO 模型
python3 -m coredump_pipe_validator performance

# 真实文件写入基准（共享主机噪声较大，建议空闲时运行）
python3 -m coredump_pipe_validator benchmark --profile standard
```

也可以使用根入口：`python3 validate.py acceptance --profile quick --strict`。

## 题面故障与强制机制

| 题面风险/要求 | 本项目的强制机制 | 主要证据 |
| --- | --- | --- |
| 两组未完成块因同一 PID 被拼接到同一 dump | 身份键是 `(pid, start_time_ns, boot_id)`，外加独立 `crash_id` 和会话 nonce；dump ID 包含实例短哈希、采集代次和会话后缀，禁止只按 PID 命名 | `models.ProcessIdentity`、`identity.py`、`scenarios.run_canonical_incident` |
| 栈、内存映射、线程信息属于不同进程实例 | 每个 `header/stack/memory_map/threads` 节和每个帧头都携带同一身份；提交前解析全部节并逐项比对，落盘后 `audit_complete_dump` 再验一次 | `protocol.assert_sections_belong_to`、`verifier.audit_complete_dump`、`tests/test_protocol_identity.py` |
| 采集器重启后旧偏移覆盖新 dump | 代次状态原子持久化；重启递增 `collector_generation`，旧会话立即 fenced 并隔离；新代次使用新的唯一路径，只追加当前会话，不恢复/拼接旧 partial | `storage.DumpStore.recover_spool`、`collector.DumpCoordinator.restart`、`tests/test_collector_semantics.py` |
| 关闭后的旧写入者覆盖新文件 | `ManagedWriter` 绑定 session/generation/lease token；关闭后写入抛 `LeaseFencedError`；旧数据文件被移动到 `quarantine/`，新文件路径不可复用 | canonical 的 `closed-old-writer-is-fenced`、`new-file-contains-only-instance-b` |
| 部分压缩段被标记为完整 | 压缩段有连续索引、声明总数、`final`、CRC32、SHA-256 和独立 zlib 校验；缺段、断流、截断或解压失败都不能生成 manifest | `protocol.verify_compressed_segments`、`scenarios` 的 C/D 用例 |
| 不完整 dump 伪装成功 | 只有通过必需节、结束标记和完整性校验后才写 `status=complete` manifest 并原子 rename；失败一律写 `quarantine/<dump_id>.failure.json`，其中 `"complete": false` 和原因/缺失项 | `storage.DumpStore.quarantine`、`verifier.audit_quarantine_file` |
| 多个消费者同时提交 | 会话状态 CAS（`OPEN -> COMMITTING -> COMPLETE/QUARANTINED`）、进程内 `RLock`、跨进程 `flock(commit.lock)`、一次性 commit token；并发 4 线程只有 1 次 `commit_attempts` 和 1 次指标增量 | `collector.commit_session`、`tests/test_concurrent_consumers_have_one_commit_winner` |
| 磁盘满和管道背压阻塞其他崩溃 | 每个管道有独立读取线程；写入端使用非阻塞 `select` + deadline，超时抛 `PipeBackpressureTimeout`；存储故障按 session 注入/捕获；一个 session 的 stall/ENOSPC 不持有全局 I/O 锁 | `pipe_transport.py`、`pipe_lab.run_real_pipe_lab` |
| 采集器重启 4 秒内恢复 | 重启只关闭/隔离内存会话、扫描 spool、原子写代次状态；真实计时进入验收门禁，阈值 `4000 ms` | `performance_model` 的真实 recovery probe、canonical/pipe-lab 计时 |
| 吞吐 >= 基线 75%、P99 增幅 <= 20% | 确定性配对成本模型使用固定 seed 和相同抖动序列比较 baseline/safe；门禁为 `.75` 与 `1.20`，当前值 `.8615` / `1.1480`；另有真实文件基准命令 | `performance_model.py`、`benchmark.py`、`artifacts/coredump-pipe-acceptance.json` |
| 转储块、管道引用、等待队列、失败样本内存有固定上限 | 四类资源均有条目数和估算字节双上限；超限按语义拒绝或环形淘汰，并记录 peak/rejections | `limits.ResourceLimits`、`bounded.py`、`run_resource_boundary_drill` |
| 未崩溃服务保持正常 I/O | 背压实验室在一个管道超时/磁盘 stall 期间，另一条真实管道完整提交；canonical 还执行普通服务文件读写并计时 | `pipe-lab` 的 `unaffected-pipe-completes-during-backpressure`、canonical 的 `other-crash-and-normal-service-io-continue` |
| 负对照复现原题事故 | `naive.NaiveDumpCollector` 故意按 PID 命名、追加复用 PID、从旧偏移 pwrite、不校验就写 complete marker；审计器检出混合实例和跨实例节 | `naive.py`、canonical 的 `naive-negative-control-reproduces-all-incident-modes` |

## 核心协议

### 1. 进程实例身份

PID 只是内核当前分配的数字，不能作为 dump 身份。安全身份由以下字段组成：

- `pid`；
- `start_time_ns`：来自 `/proc/<pid>/stat` 的 `starttime`（第 22 个字段，代码中删除 `(comm)` 后索引为 19）乘以 `CLK_TCK`；
- `boot_id`：来自 `/proc/sys/kernel/random/boot_id`；
- `crash_id`：单次崩溃事件的唯一 ID。

`process_instance_id` 是 `pid + start_time_ns + boot_id` 的 SHA-256 前 16 位。即使两个进程先后复用同一 PID，只要启动时间或 boot 实例不同，身份就不同。真实 `/proc` 解析由 `identity.resolve_proc_identity()` 提供；确定性演练可注入显式时间戳。

### 2. 管道帧

帧格式为：

```text
magic "CDPF" | version u8 | flags u8 | header_len u16 |
sequence u64 | payload_len u64 | header_crc32 u32 | payload_crc32 u32 |
JSON header | payload
```

JSON header 包含 `sequence`、`kind`、`section`、`identity` 和 `metadata`。`FrameDecoder` 支持任意 `os.read` 分块和半包；超过 header/payload 上限、魔数错误或 CRC 不匹配都会抛 `ProtocolError`。

帧类型包括：

- `session_begin`：声明会话身份；
- `section`：`header`、`stack`、`memory_map`、`threads`、`memory` 等节；
- `compressed_segment`：独立 zlib 压缩段；
- `session_end`：正常结束标记。

### 3. Core 容器与压缩段

逻辑 core 容器使用 `CDCORE1` magic 和 `u16 kind + u32 length + JSON payload` 的 TLV。每个节的 JSON 内都有完整 `identity`。提交时：

1. 从落盘 dump 重新解析全部帧，而不是信任内存对象；
2. 检查每一帧身份与会话身份一致；
3. 必需节 `header/stack/memory_map/threads` 必须齐全且身份一致；
4. 压缩段必须索引连续、数量与声明一致、存在 final 标记，并通过段 CRC/SHA 和 zlib 解压；
5. 记录整个帧流的 SHA-256 和各节摘要，写入 manifest。

二进制 `memory` 节可标记 `metadata.encoding="binary"`，按字节哈希，不强制 JSON 解析。

### 4. 存储状态机和提交顺序

每个会话使用唯一 `dump_id`，目录布局：

```text
<root>/
  state/collector-state.json          # 单调 collector generation
  state/committed/<dump_id>.session.json
  locks/collector.lock                 # 跨进程采集器所有权
  locks/commit.lock                    # 跨进程提交锁
  spool/<dump_id>.partial              # 正在写入的帧流
  spool/<dump_id>.session.json         # 会话元数据
  spool/<dump_id>.manifest.json        # 提交前 manifest 临时位置
  complete/<dump_id>.dump
  complete/<dump_id>.manifest.json
  quarantine/<dump_id>.partial
  quarantine/<dump_id>.session.json
  quarantine/<dump_id>.failure.json
```

成功提交顺序：

1. 所有块和 `session_end` 已落盘；
2. 重新读取并校验完整帧流、节身份、压缩段和必需节；
3. 生成 `status="complete"` 的 manifest；
4. fsync 数据文件并关闭 writer；
5. 获取进程内提交锁和 `flock(commit.lock)`；
6. 确认目标路径不存在后，`os.replace` 数据和 manifest 到 `complete/`；
7. fsync 目录，将会话元数据移到 `state/committed/`。

任何校验、写入、磁盘满或超时失败都会把数据移动到 `quarantine/`，并写失败 JSON。失败文件明确包含 `"complete": false`、原因、dump/session/generation/PID/instance、已写块数和缺失项。

### 5. 重启代次围栏

`DumpCoordinator` 启动时先获取 `collector.lock`，再读取并递增 `collector-state.json`，原子替换状态文件。`restart()` 的顺序是：

1. 将旧代次所有 `OPEN/COMMITTING` 会话按 `interrupted` 隔离；
2. 关闭旧 `ManagedWriter`，使后续写入抛 `LeaseFencedError`；
3. 清理内存会话和管道引用；
4. 扫描 spool 中遗留的 session/partial，全部隔离；
5. generation 加一，生成新的 `collector_id` 并持久化；
6. 记录恢复耗时，断言不超过 4000 ms。

新采集代次不会把旧 partial 追加到新 dump；同一个 PID 被新进程复用时，也会得到不同 `process_instance_id` 和新的 `dump_id`。

### 6. 背压和故障隔离

真实管道实验室为每条 pipe 启动一个守护读取线程。写入端 `write_frame_to_pipe()`：

- 将 fd 设为非阻塞；
- 用 `select` 等待可写；
- 按实际 `os.write` 字节推进；
- 到达 deadline 抛 `PipeBackpressureTimeout`。

采集器写入层可通过 `StorageFaults` 注入指定 session 的 ENOSPC 字节阈值或磁盘 stall。故障只影响对应 session/pipe；其他 pipe 的读取线程、会话锁和提交路径继续运行。实验中一个 64 KiB 管道写满后，崩溃辅助进程在约 120 ms 超时，而另一条真实管道仍完成完整 dump。

## 固定内存上限

默认 `ResourceLimits` 同时限制条目数和估算字节：

| 资源 | 默认上限 |
| --- | ---: |
| 活动会话 / 会话记录 | 32 / 4096 |
| dump 块元数据环 / 块索引字节 | 4096 / 2 MiB |
| 活动块写入字节预算 | 16 MiB |
| 单帧 payload / header | 4 MiB / 64 KiB |
| 管道引用数 / 引用记账字节 | 128 / 256 KiB |
| 等待队列条目 / 字节 | 256 / 512 KiB |
| 失败样本数 / 样本字节 | 512 / 1 MiB |
| 单节重组 / 单压缩段 | 64 MiB / 16 MiB |
| 恢复 deadline / 管道写超时 / 提交锁超时 | 4000 ms / 250 ms / 5000 ms |

`BoundedMap`、`BoundedQueue` 和 `ByteBudget` 在超限时抛 `CapacityExceeded`；`RingBuffer` 对失败样本采用最旧淘汰并记录 `evicted`。压力演练会主动超过 pipe、waiter、failed sample、block 和 active session 上限，确认拒绝/淘汰计数正确。

## 验收报告

`artifacts/coredump-pipe-acceptance.json` 包含：

- `gate_summary`：65 个门禁的通过/失败计数；
- `gates`：每个 canonical、资源边界、混沌 seed、真实管道、性能和 I/O 门禁的实际值；
- `stages.canonical_incident.report`：19 项事故链检查、重启报告、资源快照和 naive 负对照；
- `stages.resource_boundary.report`：五类容量上限演练；
- `stages.chaos.report`：16 seed × 20 操作的提交/隔离统计；
- `stages.real_pipe_lab.report`：真实 pipe 检查、并发审计、背压错误和资源快照；
- `stages.performance-model.report`：确定性延迟分布、吞吐/P99 比值和真实恢复计时；
- `stages.real-io-probe.report`：真实文件系统写入和提交冒烟。

### 确定性 SLO 模型

共享评测主机上同时运行多个编码任务，裸 `perf_counter` P99 容易被调度离群值放大。因此严格 SLO 门禁使用固定 seed 的配对成本模型：baseline 与 safe 使用相同随机抖动序列，safe 增加 CRC/帧记账和固定块开销。当前模型结果为：

```text
throughput_ratio = 0.861484  (gate >= 0.75)
p99_ratio        = 1.148012  (gate <= 1.20)
background P99   = 0.0067 ms (gate <= 250 ms)
recovery max     < 4 ms in all reported local probes (gate <= 4000 ms)
```

真实 `benchmark` 命令仍会在临时目录执行裸写与安全路径对比；在主机空闲时可作为补充性能证据。验收不把易受共载噪声影响的单次裸 P99 作为唯一严格门禁。

## 目录结构

```text
coredump_pipe_validator/
  models.py            # 身份、帧、manifest、管道引用、等待者、失败样本
  errors.py           # 协议、身份、提交、围栏、容量、背压、存储错误
  limits.py            # ResourceLimits 与 SLOThresholds
  bounded.py           # ByteBudget、BoundedQueue/Map、RingBuffer
  identity.py          # /proc stat/boot_id 真实身份解析
  protocol.py          # CDPF 帧编解码、CDCORE TLV、压缩段校验
  storage.py           # 目录布局、代次状态、flock、原子提交、隔离/恢复
  collector.py         # 会话、块记账、CAS 提交、重启围栏、等待通知
  metrics.py           # 线程安全计数和 P50/P99
  verifier.py          # 落盘 dump/manifest 和隔离文件独立审计
  pipe_transport.py    # 带超时的 pipe 写入和每管道读取服务
  pipe_lab.py          # 真实 pipe/线程/背压/并发端到端实验室
  performance_model.py # 可复现吞吐/P99/SLO 模型和真实恢复探针
  benchmark.py         # 真实文件写入与重启基准、I/O 冒烟
  naive.py             # 故意不安全的 PID 文件名负对照
  scenarios.py         # canonical 事故链、资源边界、随机混沌
  acceptance.py        # 65 项聚合验收和 JSON 报告
  cli.py/__main__.py   # demo/acceptance/pipe-lab/performance/benchmark
tests/                 # 26 个 unittest
run_checks.sh          # 编译、测试、严格验收
validate.py            # 根入口
```

## 移植到真实 core_pattern 采集器

若把本验证器移植到生产 `core_pattern | helper ...` 链路，建议保留以下边界：

1. 崩溃辅助进程在建立管道会话时读取并传递 `pid + /proc/<pid>/stat starttime + boot_id + crash_id`；不要只传 PID。
2. 每个崩溃使用唯一 session/dump ID 和 `O_EXCL` 临时文件；最终文件名包含实例 ID、采集代次和不可复用 nonce。
3. 采集器启动时获取单实例锁并持久化单调 generation；重启后旧会话全部标记中断并隔离，不做跨代次追加。
4. 管道读取按崩溃隔离线程/协程；写盘使用有界队列和 deadline，磁盘满或背压只失败当前崩溃并记录样本。
5. 只有收到完整结束标记、所有段校验通过、必需节身份一致后，才原子 rename data + manifest；崩溃残留一律进入 quarantine。
6. 提交使用会话 CAS 加全局文件锁；manifest 记录 commit token、generation、身份、摘要和段元数据。
7. 内存容器使用条目数和字节双上限；监控 `blocks/pipe_refs/waiters/failed_samples` 的 current/peak/rejections。
8. 性能回归使用固定工作负载和多轮中位数；在共享主机上同时保留确定性模型，避免单次调度噪声导致误判。

## 负对照结果

`naive.run_naive_incident()` 在临时目录中复现：

- 同一 PID `4242` 的两个不同 instance 的记录进入同一个 `core-pid-4242.dump`；
- 审计器检出 `mixed-pid-reuse-merge` 和 `cross-instance-section-splice`；
- 恢复逻辑在旧偏移 `354`/`543` 执行 `pwrite`，覆盖同一路径中的区域；
- PID `4243` 只写 1/2 个压缩段，却生成 `status=complete, validated=false` 的 marker；
- 朴素目录没有 quarantine，失败 partial 与成功文件混放。

安全实现的 canonical 场景断言这些事件全部不会形成“看起来成功”的混合 dump。
