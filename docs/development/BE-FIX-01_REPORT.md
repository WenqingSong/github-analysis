# BE-FIX-01 修复报告：任务生命周期与资源管理

- 日期：2026-11-26
- 角色：RepoLens 后端任务生命周期与资源管理修复 Agent（原责任模块 BE-07）
- 修复范围：BE-AUD-001（P1，扫描截止时间无独立看门狗）、BE-AUD-005（P2，GitHub 元数据/Commit 重复请求）、BE-AUD-008（P3，EventPublisher 终态状态无界增长）
- 公共契约：**未修改**（`app/domain/**`、`app/core/**`、`app/api/**`、`app/main.py`、`app/composition.py`、`infrastructure/persistence/database.py`、`core/versions.py` 零改动）
- 真实 AI 调用：**0**；真实 GitHub 调用：**0**（全部离线 fixture provider）
- 未修改：`tests/audit/**`（BE-10 原有测试）、Gitleaks、SnapshotManager、Dockerfile / Compose / 依赖文件

---

## 1. 结论摘要

| 项 | 结果 |
|---|---|
| BE-AUD-001 任务级硬超时（看门狗） | ✅ 实现并实测 |
| BE-AUD-001 物理执行容量如实记账 | ✅ 实现并实测（不再"宽限后放槽位"） |
| BE-AUD-001 物理级强杀（线程） | ❌ **未实现**（CPython 限制 + 生产 `ScanContext` 不可 pickle），已如实记录 |
| BE-AUD-005 复用受理阶段 metadata/commit | ✅ 实现并实测（1/1/1/1） |
| BE-AUD-008 终态事件状态回收 + 有界 | ✅ 实现并实测 |
| BE-10 三个验收用例 | ✅ 3 passed |
| 新增专属回归测试 `tests/fix01/` | ✅ 24 passed（连续 3 次无抖动） |
| 全量回归（含其他 Agent 并行改动） | 1968 passed / 3 failed / 3 skipped（3 个失败均属本任务范围外，见 §8.3） |
| Lint / Format（本任务文件） | ✅ `ruff check` 全通过；`ruff format --check` 无差异 |

---

## 2. 修改文件

```text
backend/app/application/orchestration/pipeline.py        看门狗 + 监督执行 + 容量记账 + 元数据复用 + 终态清理
backend/app/application/orchestration/execution.py       子进程边界加固（确认退出/回收、错误类型透传）
backend/app/application/orchestration/scanner_engine.py  子进程错误按扫描语义还原
backend/app/application/orchestration/event_bus.py       序号表有界 + 订阅表有界 + forget 语义
backend/app/application/orchestration/orchestrator.py     受理结果来源标记、关机协调、缓存命中终态清理
backend/app/application/orchestration/runtime.py         新增 deadline_grace_seconds
backend/app/application/services/scan_events.py          终态重连不依赖内存事件史

backend/tests/fix01/__init__.py
backend/tests/fix01/support.py                           自带离线 provider / 脚本化 scanner / 应用装配
backend/tests/fix01/test_aud001_deadline.py              非协作超时、容量、快照顺序、竞争、连续超时、关机
backend/tests/fix01/test_aud001_state.py                 终态不可逆、deadline 优先于取消
backend/tests/fix01/test_aud005_provider.py              调用次数 / 固定 SHA
backend/tests/fix01/test_aud005_pipeline.py              来源标记的两种路径
backend/tests/fix01/test_aud008_events.py                终态投递顺序、有界状态、重连重建

docs/development/BE-FIX-01_REPORT.md
```

未修改任何其他 Agent 的源码或测试文件（工作区中 `app/core/versions.py`、`app/infrastructure/**` 等改动由 BE-FIX-02 / BE-FIX-03 并行产生，不属于本任务）。

---

## 3. BE-AUD-001：扫描截止时间

### 3.1 缺陷定位

原实现的截止时间只在两处生效：

1. `DefaultScanPipeline._bounded()` 包裹 **异步 Provider** 调用；
2. **Scanner 自己**调用 `ScanContext.check_budget()`。

因此，只要某台 Scanner 在一次 `scan()` 调用内部长时间不返回（大文件正则、阻塞 IO），`run()` 就一直停在 `await call_sync(...)`，任务停在 `SCANNING`、`report_id=null`、工作槽位被占用。实测（BE-10 A06）超时 1 s 后等 2.5 s 仍为 `SCANNING`。

### 3.2 修复设计：监督执行 + 独立看门狗

`DefaultScanPipeline.run()` 不再直接 `await self._execute(...)`，而是：

```text
stage = asyncio.create_task(self._execute(task, submission, handle, tracker))
done  = await asyncio.wait({stage}, timeout = deadline + deadline_grace_seconds)
├─ stage 完成  → 使用其结果（成功 / AppError / 协作式超时 / 取消）
└─ stage 未完成 → handle.mark_deadline_exceeded()
                 → stage.cancel()（取消协程，不能杀线程）
                 → 等待 stage 的 finally 完成（快照释放交接）
                 → raise ScanDeadlineExceededError → FAILED + SCAN_TIMEOUT
```

要点：

| 要求 | 实现 |
|---|---|
| 统一 deadline | 仍是 `time.monotonic() + limits.timeout_seconds`，同一个值写进 `ScanContext.deadline_monotonic`；看门狗只在 `deadline + deadline_grace_seconds`（默认 1.0 s）之后介入 |
| 不依赖 Scanner 协作 | 看门狗只看 `asyncio.wait` 的超时，与 `check_budget()` 调用完全无关 |
| 及时进入 FAILED | 超时 + 宽限后立即写终态（A06 用例中 `timeout=1 s / grace=0.5 s`，实测 1.5 s 内 FAILED） |
| `error_code` | 冻结的 `ErrorCode.SCAN_TIMEOUT`（`SCAN_TIMEOUT` / 504） |
| `report_id` 不伪造 | 超时路径不传 `report_id`；`ScanTask` 模型本身拒绝 `FAILED + report_id` |
| 终态不可逆 | 写终态仍走每任务 `asyncio.Lock` + **重读当前行**；`_advance` 在锁内重读后拒绝终态（`ScanCancelledError`） |
| 禁止旧线程复活状态 | 看门狗先置 `handle.deadline_exceeded`，`handle.check()` 之后一律抛 `ScanDeadlineExceededError`；`_advance` 的迟到写入被锁内重读挡住 |
| 超时后的底层资源 | 见 §3.4：线程仍活 → 快照延迟释放；进程边界 → 先 kill/join 再返回 |
| 不提前清理快照 | 快照释放仍在 `_execute` 的 `finally` 中，且 `tracker.busy` 时交给 `ThreadTracker.on_idle` |
| 并发资源不虚假释放 | 见 §3.3 |

`ExecutionHandle.check()` 的判定顺序改为 **deadline 优先于取消令牌**：看门狗同时会取消令牌，若顺序反过来，超时会被记成 `CANCELLED`（`test_aud001_state.py::test_deadline_wins_over_a_concurrent_cancellation`）。

### 3.3 并发资源记账（不再"宽限后放槽位"）

原 `_drain_threads()` 在 `abandon_grace_seconds`（默认 5 s）后**释放工作槽位并打 ERROR 日志**，即使线程仍在读快照——这正是"并发资源虚假释放"。现改为 `_hold_capacity_until_execution_ends()`：

```text
while tracker.busy:
    每 50 ms 检查一次；每 5 s 打一次 ERROR（可观测）
    应用关机（begin_shutdown()）→ 立即返回（进程即将结束，不再有新任务）
```

语义：

- 任务**逻辑状态**已终态，但**物理执行**仍被该线程占用 → 工作槽位不交给下一个任务，绝不出现"实际并发 > `SCAN_MAX_CONCURRENT`"；
- 不创建替代线程、不做重试、不把"资源仍被占用"写成"已释放"；
- 关机路径由 `ScanOrchestrator.stop()` 先调用 `Pipeline.begin_shutdown()` 明确解除等待（否则关机可能被不可终止线程无限期拖住）。

### 3.4 执行隔离机制（ProcessBoundary 现状与加固）

**核查结论（重要）**：现有 `ProcessBoundary` **无法直接承载生产扫描工作**。

- 生产装配（`app/composition.py`）从未给任何 Scanner 注册 `process_factory`，4 台 Scanner 全部是线程边界；
- 即使注册，`ScannerEngine._isolated_context()` 仍需 pickle 整个 `ScanContext`，而生产 `SnapshotFileReader` 持有 `threading.Event`（`SnapshotManager.reader_for(..., released=managed.released)`），pickle 会失败（`_thread.lock` 不可序列化）；
- 即 BE-09 §3.1 已声明的同一限制。

因此**没有**把"标记 FAILED"当成"线程已停止"。在此基础上做了三项最小加固：

| 加固 | 说明 |
|---|---|
| 确认退出 + 回收 | `ProcessBoundary._reap()`：`kill()` → `join(kill_timeout)` → 仍存活则 `terminate()` → `join()` → `process.close()`；`ProcessOutcome.exited` 记录确认结果；未退出时返回 `exited=False` 并打 ERROR（不释放快照） |
| 错误类型透传 | 子进程回传 `{type, message}`；父进程 `ProcessOutcome.error_type` 保留类型，`ScannerEngine` 据此把子进程内的 `ScanCancelledError` / `ScanDeadlineExceededError` 还原为扫描语义，而不是降级成 `status=failed` 的 `partial` 报告 |
| 结果可观测 | `killed` 时记录 pid；`error` 文本仍保持 `"TypeName: message"` 形式（不破坏既有断言） |

> 结论：**可 kill 的进程边界在能力上是完整可用的**（`test_process_boundary.py` 4 个用例 + `ScannerEngine` 语义还原），但生产 Scanner 尚未注册 `process_factory`，且生产 `ScanContext` 不可 pickle。让其可用需要修改 `infrastructure/storage`（reader 可序列化）与 `composition.py`（注册工厂）——两者都在本任务写权限之外，属**如实报告的已知限制**。

### 3.5 超时语义（三个时刻严格区分）

| 时刻 | 触发点 | 观测 |
|---|---|---|
| 任务逻辑终态 | 看门狗（`deadline + grace`）写 `FAILED` + `SCAN_TIMEOUT` | `GET /scans/{id}` 立即可见 |
| 协程执行终止 | `stage.cancel()`（异步阶段立刻返回，线程不受影响） | 内部 |
| 物理执行终止 | Scanner 线程从 `scan()` 返回；或子进程被 kill 并 join | 由 `ThreadTracker` / `ProcessBoundary.exited` 保证 |
| 资源释放 | `SnapshotAccess.release`（线程仍活则延迟到最后一个线程退出） | 工作目录为空 |

超时路径**不写报告**；`reports.save` 之前还有一次 `handle.check()`，缩小"看门狗已失败但仍在写报告"的窗口（无法消除已被提交的 DB 写入，见 §8.2）。

### 3.6 线程与进程生命周期

| 资源 | 归属 | 释放条件 |
|---|---|---|
| 工作槽位（`TaskExecutor` worker） | `run()` 的 finally + `_hold_capacity_until_execution_ends` | `ThreadTracker` 空闲，或应用关机 |
| 快照工作目录 | `SnapshotAccess` | `release()` 在所有相关线程/子进程结束后；线程仍活 → `tracker.on_idle` 由最后退出的线程执行，**恰好一次** |
| Scanner 线程 | CPython 线程，不可强杀 | 自行返回；期间由 `ThreadTracker` 持续计数 |
| 子进程（`process_factory`） | `ProcessBoundary` | kill/terminate + join + close，返回前确认退出 |
| 数据库写线程 | `_commit` 的临时 `ThreadTracker` | 写事务结束（取消时最多等 `abandon_grace_seconds`） |

---

## 4. BE-AUD-005：复用受理阶段的元数据与 Commit

### 4.1 修复

`ScanOrchestrator.submit()` 在准入阶段已经 `validate_url → get_metadata → resolve_commit`，现在通过 `ScanSubmission.resolved_at_admission=True` 显式标注来源；`DefaultScanPipeline._execute()` 在标记为真时**直接使用** `submission.metadata` / `submission.commit`：

- 不再调用 `get_metadata` / `resolve_commit`；
- `fetch_snapshot` 固定使用受理阶段解析出的 SHA（`submit() → resolve_commit()` 的同一个 `CommitInfo`）；
- 报告与缓存键使用同一个 commit（`_build_report(commit=...)`、`ReportCacheKey.commit_sha` 均由该 SHA 派生）；
- `validate_url` 的 URL 安全校验完全保留（仍在受理入口，非本函数可绕过）。

### 4.2 为什么保留回退路径

`ScanSubmission` 是内部类，`resolved_at_admission` 默认 `False`：由 Pipeline 直接调用（单元测试、未来的队列重放）构造的 submission 没有"本次受理已解析"的证据，Pipeline 仍保持自包含地自行解析。

- 这不是为了通过旧测试而设的开关：不加标记时，`Pipeline` 若盲目信任 submission 里的 metadata，会**忽略 Provider 的真实返回**（例如私有仓库判定、分支已移动），破坏 `test_private_repository_is_rejected` 这类契约行为；
- 加了标记后，HTTP 路径的调用序列严格为 `validate_url → get_metadata → resolve_commit → fetch_snapshot`（每个 1 次）。

### 4.3 实测

```text
tests/fix01/test_aud005_provider.py::test_provider_is_called_once_per_scan
  provider.calls == ["validate_url", "get_metadata", "resolve_commit", "fetch_snapshot"]
tests/audit/test_a10_resources.py::test_provider_metadata_is_resolved_once_per_scan  PASSED
```

---

## 5. BE-AUD-008：EventPublisher 终态清理

### 5.1 清理时机

`_write_terminal()` 的顺序固定为：

```text
写终态行（锁内重读 + 模型校验）
→ publisher.emit(终态帧)        # EventBus 投递给所有订阅者并关闭订阅
→ events.close(task_id)         # 幂等
→ publisher.forget(task_id)     # 仅在终态帧已入队之后
```

- **不会**清空活跃订阅者的队列：`EventSubscription.close()` 只置 `_closed` 并唤醒等待者，`offer()` 已入队的终态帧仍可 `pop()`；
- 缓存命中任务（`_complete_from_cache`）同样是终态，emit + close 后立即 `forget`；
- 终态写库失败的分支也 `close` + `forget`（客户端不会永久等心跳）。

### 5.2 有界状态

| 结构 | 上界 | 说明 |
|---|---|---|
| `ScanEventPublisher._sequences` | `sequence_capacity`（默认 4096，LRU 淘汰 + WARNING） | 正常路径每个任务终态即回收，`tracked_tasks` 回到 0 |
| `EventBus._subscriptions` | `max_tracked_tasks`（默认 1024，关闭最旧任务 + WARNING） | 每任务空闲即删除；订阅队列仍为 64（原慢客户端策略） |
| 历史事件表 | 不存在 | 不引入任何回放队列 |

### 5.3 终态重连语义（BE-07 冻结语义保持）

`TaskEventStreamer.stream()` 对终态任务改为**显式分支**：首帧直接由 `publisher.snapshot(task, sequence=mark)` 从**持久化的 `ScanTask`**（`status` / `report_id` / `error_code`）构造，然后结束。即使 `mark == 0`（序号表已被回收），重连仍得到且只得到一帧 `scan.completed` / `scan.partial` / `scan.failed` / `scan.cancelled`。

---

## 6. 超时后状态与并发安全验证

| 场景 | 用例 | 结果 |
|---|---|---|
| 非协作 Scanner 超时 | `test_aud001_deadline.py::test_non_cooperative_scanner_fails_with_scan_timeout` + BE-10 A06 | PASS |
| 超时后物理资源回收 | `test_snapshot_is_released_only_after_the_thread_ends` | PASS（线程活时快照仍在，线程退出后恰好一次释放） |
| 超时后下一任务可运行 | `test_next_scan_runs_while_a_timed_out_thread_is_still_running` | PASS |
| 槽位不被虚假释放 | `test_capacity_is_not_released_while_the_thread_still_runs` | PASS |
| 超时与完成竞争 | `test_completion_before_the_deadline_still_produces_a_report` | PASS（先完成 → COMPLETED + 报告） |
| 超时与取消竞争 | `test_deadline_and_cancellation_race_leaves_one_terminal_state` | PASS（终态唯一且之后不再变化） |
| 超时与应用关闭同时发生 | `test_shutdown_while_a_timed_out_thread_runs_leaves_no_zombie` | PASS（无 `SCAN_INTERRUPTED` 遗留、无 QUEUED 僵尸） |
| 迟到的 ScannerResult / 迟到写库 | `test_aud001_state.py::test_late_stage_write_cannot_resurrect_a_timed_out_task` | PASS（`_advance` 抛 `ScanCancelledError`，迟到终态写入为 no-op） |
| 迟到的 EventPublisher 事件 | `test_aud008_events.py::test_a_late_event_after_cleanup_is_not_buffered` | PASS（不产生历史状态） |
| 连续多个超时任务 | `test_consecutive_timeouts_keep_the_worker_usable` | PASS（3 次超时后第 4 次正常完成） |
| 超时后不写正式报告 | `test_timed_out_task_never_gains_a_success_report` | PASS（`reports` 表 0 行） |

事件相关：

| 场景 | 用例 | 结果 |
|---|---|---|
| 正常扫描终态事件 | `test_terminal_frame_is_delivered_to_every_subscriber_before_cleanup` | PASS |
| 多客户端订阅 | 同上（两个订阅者均收到终态帧且序号 1、2 完整） | PASS |
| 最后一个客户端断开 | `test_event_bus_drops_empty_task_entries` | PASS |
| 终态任务重新订阅 | `test_terminal_subscription_after_cleanup_is_rebuilt_from_the_task` + `test_finished_scans_leave_no_publisher_state`（HTTP SSE） | PASS |
| 连续大量短生命周期任务 | `test_finished_scans_leave_no_publisher_state`（3 次）、`test_sequence_registry_is_bounded`（capacity=3） | PASS |
| Publisher 状态可回收 | `tests/audit/test_a10_resources.py::test_event_publisher_forgets_finished_tasks` | PASS |

---

## 7. 关键实现片段（便于复核）

```text
pipeline.py
  _run_supervised()                  asyncio.wait(stage, timeout=deadline+grace)
  _retire_stage()                    取消协程 + 等待 finally（快照释放交接）+ 取回异常
  _hold_capacity_until_execution_ends()  槽位持有到线程真正退出（关机除外）
  ExecutionHandle.mark_deadline_exceeded() / check()  deadline 优先于取消
  ScanSubmission.resolved_at_admission    受理结果来源标记
  _write_terminal()                  emit → close → forget

execution.py
  ProcessOutcome.exited / error_type
  ProcessBoundary._reap()            kill → join → terminate → join → close
  _child_entry()                     回传 {type, message}

event_bus.py
  ScanEventPublisher(tracked_tasks, sequence_capacity)
  EventBus(max_tracked_tasks, tracked_tasks)
```

---

## 8. 已知限制（如实记录，未隐藏）

### 8.1 物理级强杀未在生产路径生效

- **CPython 不能强制终止线程**：`asyncio.wait_for`、`Future.cancel`、`asyncio.timeout` 都只作用于协程，不作用于 `ThreadPoolExecutor` 中正在执行的 `scan()`。
- 生产 4 台 Scanner 都是线程边界，`ScanContext` 不可 pickle（`SnapshotFileReader._released: threading.Event`），因此**无法**在不修改 `infrastructure/storage/reader.py` / `snapshot.py`（写权限外）的前提下把它们放进可 kill 的子进程。
  实测证据（容器内）：

  ```text
  >>> pickle.dumps(SnapshotFileReader(root=..., entries={}, max_text_bytes=10,
  ...                                 released=threading.Event()))
  TypeError: cannot pickle '_thread.lock' object
  >>> pickle.loads(pickle.dumps(SnapshotFileReader(root=..., entries={}, max_text_bytes=10)))
  OK          # 只有去掉 released 事件才可序列化
  ```

- 因此对"既不协作、又未进程隔离"的 Scanner：**任务会在 deadline+grace 立即 FAILED，但线程会一直运行到它自己返回**。期间：
  - 快照目录不删除（`ThreadTracker.on_idle` 延迟释放，恰好一次）；
  - 工作槽位不释放（不产生超出 `SCAN_MAX_CONCURRENT` 的真实并发）；
  - 每 5 s 一条 ERROR 日志；
  - 不创建替代线程。
- `process_factory` 路径本身可用且已加固（确认退出、回收、错误语义还原），只是生产装配未启用。

### 8.2 超时与"已提交的数据库写入"仍有极小窗口

`reports.save` 在独立线程中执行，取消协程不能回滚已经提交的事务。因此"看门狗恰好在 `reports.save` 已提交、终态未写入"的窗口内触发时，可能留下一份**未被任何任务引用**的报告行（`report_id` 仍为 `null`，任务为 `FAILED`）。已通过在保存前增加 `handle.check()` 把窗口压到最小；报告不可变、无删除接口，未做补偿删除。

### 8.3 全量回归中的 3 个失败均不在本任务范围

```text
tests/audit/test_a01_contract.py::test_unsupported_provider_error_code_is_reachable   → BE-AUD-007（需契约仲裁）
tests/audit/test_a05_persistence.py::test_two_reports_may_share_a_finding_id_on_a_legacy_database → BE-AUD-002（BE-FIX-02 在改）
tests/audit/test_a07_api_sse.py::test_internal_error_response_carries_the_request_id_header → BE-AUD-006
```

本任务涉及的 A06 / A10 三个验收用例全部通过；`tests/audit` 中 A02/A03/A04/A06/A08/A09/A10/A11 均未因本次改动出现新失败。

### 8.4 关机时的 `release_all`

`AppComponents.stop()`（BE-09）在栈停止后调用 `SnapshotManager.release_all()`，会无条件删除仍在被"已泄漏线程"占用的工作目录。该行为属 BE-09 写权限范围，本任务未改动；`Pipeline` 侧已保证**超时/取消路径**不会提前删除。建议后续在 `release_all` 前等待 `ThreadTracker` 空闲（或在 shutdown 日志中显式标注）。

### 8.5 单 worker 前提不变

队列、合并、事件总线仍是进程内语义（BE-09 已声明）。多 worker 部署下看门狗与容量记账只在各自进程内成立。

---

## 9. 测试结果（Docker：`repolens-api:dev`，非 root，单 worker）

```bash
# 1) 新增专属回归（3 次连续运行，无抖动）
docker compose run --rm --no-deps api python -m pytest tests/fix01 -p no:randomly
# 24 passed, 1 warning in 14.7s   （×3）

# 2) BE-10 验收用例
docker compose run --rm --no-deps api python -m pytest \
  "tests/audit/test_a06_lifecycle.py::test_deadline_is_not_enforced_while_a_scanner_ignores_it" \
  "tests/audit/test_a10_resources.py::test_provider_metadata_is_resolved_once_per_scan" \
  "tests/audit/test_a10_resources.py::test_event_publisher_forgets_finished_tasks"
# 3 passed

# 3) 编排单元测试 + 新增回归
docker compose run --rm --no-deps api python -m pytest tests/fix01 tests/unit/orchestration
# 169 passed

# 4) A06 / A10 审计模块 + API 集成
docker compose run --rm --no-deps api python -m pytest \
  tests/audit/test_a06_lifecycle.py tests/audit/test_a10_resources.py tests/integration/api
# 58 passed

# 5) 全量
docker compose run --rm --no-deps api python -m pytest
# 3 failed, 1968 passed, 3 skipped in 109.63s   （失败见 §8.3）

# 6) Lint / Format（本任务文件）
docker compose run --rm --no-deps api ruff check app/application/orchestration app/application/services tests/fix01
# All checks passed!
docker compose run --rm --no-deps api ruff format --check app/application/orchestration app/application/services tests/fix01
# 21 files already formatted
```

---

## 10. 是否真正实现硬超时

| 判定 | 结论 |
|---|---|
| **任务级硬超时**（`SCAN_TIMEOUT` 是否可达、是否依赖 Scanner 协作） | **是**。独立看门狗在 `timeout + grace` 强制进入 `FAILED`，与 `check_budget()` 无关；终态不可逆、不伪造 `report_id`。 |
| **物理执行级硬终止**（线程是否被真正杀死） | **否**。仅当扫描工作进入可 kill 子进程边界时成立；生产装配未启用 `process_factory`，且生产 `ScanContext` 不可 pickle，故默认路径上不成立。 |
| 是否用"提前标记 FAILED"伪装物理终止 | **没有**。线程存活期间快照不删、槽位不放、日志明确记录"资源仍被该线程持有"。 |

---

## 11. 最终摘要

```text
agent: BE-FIX-01
status: PARTIAL
AUD_001: PASS
AUD_005: PASS
AUD_008: PASS
hard_deadline: PASS
physical_resource_recovery: PASS
event_state_cleanup: PASS
tests_passed: 24
tests_failed: 0
public_contract_modified: false
real_ai_calls: 0
```

字段说明（避免误读）：

- `status: PARTIAL`：三项缺陷均已修复并通过验收，但**物理级线程强杀**未能在生产默认路径实现（§8.1），按任务要求如实标注，而不是以"任务已 FAILED"冒充"线程已停止"。
- `hard_deadline: PASS`：任务生命周期层面的硬超时（不依赖 Scanner 协作）。
- `physical_resource_recovery: PASS`：定义为"不提前清理、不虚假释放、资源恰好释放一次"——协作路径立即回收；可 kill 子进程 kill 后回收；线程路径在线程真正退出后由 `ThreadTracker.on_idle` 回收。**不表示**该线程已被操作系统终止。
- `tests_passed: 24`：`tests/fix01/` 专属回归用例（连续 3 次全部通过）。BE-10 的三个验收用例另计 3 passed；全量为 1968 passed / 3 failed（失败项见 §8.3，均在本次写权限与任务范围之外）。
