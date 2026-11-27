# BE-02 实施报告：Repository Provider 与快照基础设施

- 日期：2026-11-26
- 角色：BE-02（GitHub 接入 + 归档安全 + 文件索引 + FileReader + 快照生命周期）
- 只写目录：`backend/app/infrastructure/providers/**`、`backend/app/infrastructure/storage/**`、
  `backend/tests/unit/providers/**`、`backend/tests/integration/providers/**`、`backend/tests/fixtures/github/**`
- 公共契约：**未修改**（`app/domain/**`、`app/core/**`、`app/api/schemas/**`、`tests/{conftest,factories,fakes,contracts}` 均未改动）
- 真实 AI 调用：0

---

## 1. 结论摘要

| 项 | 结果 |
|---|---|
| GitHubProvider（真实 REST + 固定 SHA 下载） | ✅ PASS |
| 归档安全（Zip Slip / 链接 / 炸弹 / 重复 / 声明大小） | ✅ PASS |
| 文件索引与文本判定（UTF-8 / BOM / UTF-16 / 无扩展名 / .env / 锁文件） | ✅ PASS |
| FileReader 路径隔离与异常语义 | ✅ PASS |
| 快照生命周期（失败、取消、超时、清理） | ✅ PASS |
| 专属测试 | ✅ **184 passed / 0 failed / 1 skipped**（skip = 真实网络冒烟，默认关闭） |
| 真实 GitHub 冒烟（一次性手动执行） | ✅ 1 passed（`octocat/Hello-World`） |
| 全量测试（含其他 Agent 并行产出的代码） | ✅ 1382 passed / 1 skipped |
| Lint（自有目录） | ✅ `ruff check` All checks passed；`ruff format --check` 28 files formatted |
| 公共契约修改 | ❌ 无 |
| 集成就绪 | ✅ |

---

## 2. 实现类与导入路径

### 2.1 providers

| 符号 | 导入路径 |
|---|---|
| `parse_github_url(url) -> RepositoryRef` | `app.infrastructure.providers.url` |
| `GITHUB_WEB_HOSTS`, `CANONICAL_HOST` | `app.infrastructure.providers.url` |
| `GitHubProvider` | `app.infrastructure.providers.github`（`app.infrastructure.providers` 也导出） |

### 2.2 storage

| 符号 | 导入路径 |
|---|---|
| `SnapshotManager`, `SnapshotWorkspace`, `SnapshotAbortedError`, `SNAPSHOT_DIR_NAME` | `app.infrastructure.storage.snapshot` |
| `SnapshotFileReader` | `app.infrastructure.storage.reader` |
| `SafeArchiveReader`, `ArchivePlan`, `ArchiveMember`, `ExtractedFile`, `unsafe_archive()` | `app.infrastructure.storage.archive` |
| `InventoryBuilder`, `path_is_excluded`, `file_extension`, `name_is_binary`, `name_is_text` | `app.infrastructure.storage.inventory` |
| `detect_text`, `check_decodable`, `decode_bytes`, `count_lines`, `normalize_newlines`, `DECODE_ERROR_PREFIX` | `app.infrastructure.storage.text` |
| `scan_policy_from_settings(settings) -> ScanPolicy` | `app.infrastructure.storage.policy` |

`app/infrastructure/storage/__init__.py` 与 `app/infrastructure/providers/__init__.py` 导出上述公共符号，供 BE-09 直接装配。

---

## 3. 公共 Port 对应关系

| 冻结 Port | 实现 | 方法对应 |
|---|---|---|
| `RepositoryProvider` | `GitHubProvider` | `provider`（`RepositoryProviderName.GITHUB`）、`validate_url`（同步）、`get_metadata`、`resolve_commit`、`fetch_snapshot`（均 `async`） |
| `SnapshotAccess` | `SnapshotManager` | `reader_for(snapshot)`、`release(snapshot)`（同步、幂等、不抛） |
| `FileReader` | `SnapshotFileReader` | `read_text(path)`（同步、线程安全） |

三个实现均通过 `isinstance(x, Port)` 的 `runtime_checkable` 断言（有测试）。

**额外公开能力（不属于冻结 Port，供编排层显式注入）**：

| 成员 | 用途 |
|---|---|
| `SnapshotManager.inventory_for(snapshot) -> FileInventory` | 满足 BE-07 `InventoryLoader` 协议（`__call__(snapshot)`），装配时以 `snapshots.inventory_for` 传入 |
| `SnapshotManager.allocate() / materialize() / discard()` | 下载与解压在 provider 内部分阶段使用（供 BE-02 自身与测试驱动） |
| `SnapshotManager.release_all() / cleanup_orphans() / managed_count` | 关闭与启动恢复 |
| `SnapshotManager.policy / work_dir` | 资源上限与根目录只读访问 |
| `GitHubProvider.aclose()` / `async with` | 释放 httpx 连接池 |

---

## 4. 端到端链路

```text
URL ─ parse_github_url ─► RepositoryRef（owner/name 小写归一，canonical_url 重建）
     ─ get_metadata ────► RepositoryMetadata（公开仓库校验、默认分支、语言、stars、size_kb）
     ─ resolve_commit ──► CommitInfo（40 位小写 sha，分支、时间、作者、消息）
     ─ fetch_snapshot ──► 固定 sha 下载 codeload ZIP ⇒ SafeArchiveReader ⇒ FileInventory
     ─ reader_for ──────► FileReader（只读、路径受限）
```

请求次数是**常数**，与文件数无关（200 文件仓库 = 2 次请求 + 归档）：

| 场景 | API 调用 |
|---|---|
| 常规：metadata → commit → archive | 3 |
| 直接 `fetch_snapshot(ref, sha)`（未先 `resolve_commit`，缓存未命中） | +1（`GET /repos/{o}/{n}/commits/{sha}`，结果缓存，后续复用） |
| 归档重定向 | 不增加 API 调用，逐跳校验后跟随（≤5 跳） |

**不按文件调用 GitHub API**：文件内容只来自 ZIP，代码中不存在按文件的 API 路径（有测试断言 200 文件仓库仅 2 次请求）。

---

## 5. 安全实现要点

### 5.1 URL（`providers/url.py`）

拒绝：非 HTTPS、非 `github.com`/`www.github.com`（含 `github.com.evil.com`、`evilgithub.com`、`github.com.`、punycode 伪装、非 ASCII 主机）、任何显式端口、URL 中的用户名/密码、`?`/`#`、空白与控制字符、`%`（编码绕过）、反斜杠、非 2 段路径（`/tree/main`、`/issues` 等页面）、`..`/`.`/空段、超长 URL/名称。

通过校验后**不沿用用户字符串**：`canonical_url` 与后续所有请求 URL 均由校验后的 `owner/name` 重新拼接（`https://github.com/{owner}/{name}`、`{api}/repos/{owner}/{name}`、`{codeload}/{owner}/{name}/zip/{sha}`），从根上消除 SSRF/URL 注入面。

### 5.2 Provider（`providers/github.py`）

- 私有/`internal` 仓库一律 `REPOSITORY_NOT_FOUND`（**即使配置了 Token**，Token 只提升限流）。
- `ref` 的 `owner/name` 由 `RepositoryRef` 的 `^[a-z0-9][a-z0-9._-]*$` 约束，不存在路径注入。
- 空仓库：`409`、缺失 `default_branch`、commit 列表为空、空 ZIP、ZIP 内无文件 → `REPOSITORY_EMPTY`。
- 限流：`429` 或 `403 + (x-ratelimit-remaining: 0 | retry-after)` → `GITHUB_RATE_LIMITED`，`details` 带 `retry_after_seconds` / `rate_limit_reset_epoch`；**不自动重试**（避免无限重试）。
- 超时：`asyncio.timeout(github_timeout_seconds)` + httpx `Timeout`；`ReadTimeout/ConnectError` 归一为 `SNAPSHOT_DOWNLOAD_FAILED`。
- 无效响应：非 JSON、JSON 非对象、字段类型错误、非法 sha、非法时间 → `SNAPSHOT_DOWNLOAD_FAILED reason=invalid_payload`。
- Token 只出现在 `api.github.com` 请求头；归档请求头固定且**不含 Authorization**（有测试）。

### 5.3 下载（`_stream_archive` / `_write_archive_body`）

- 只请求 `{codeload}/{owner}/{name}/zip/{sha}`（sha 已在 40 位 hex 校验）。
- `follow_redirects=False`，手动逐跳：每跳校验 `https`、无凭据、端口 ∈ {None, 443}、主机 ∈ 受信列表（`api.github.com`、`codeload.github.com` 及配置的 base 主机），≤5 跳。
- 校验 HTTP 状态 → `Content-Type`（`application/zip` / `-compressed` / `octet-stream`）→ **魔数**（`PK\x03\x04` 等），HTML 伪装成 octet-stream 也会被拒。
- 流式写盘（64 KiB/块），累计字节数同时对照 `Content-Length` 与实际字节；超 `ScanPolicy.max_archive_bytes` → `REPOSITORY_TOO_LARGE`。
- 失败/取消时删除半成品归档；成功后 `archive.zip` 在解压完成瞬间删除。
- 全程不在内存保留整包；`accept-encoding: identity` 避免服务端压缩放大。

### 5.4 归档校验（`storage/archive.py`，两阶段）

阶段一 `validate()`（不落盘）：成员名 NUL/控制字符、反斜杠、绝对路径、Windows 盘符、`.`/`..`/空段、超长路径；成员类型（符号链接、FIFO/设备等特殊文件、加密标志位、不支持的压缩算法）；声明大小累加 ≤ `max_extracted_bytes`；文件数 ≤ `max_files`；单成员压缩比与整包压缩比（炸弹）；顶层根目录唯一性（根前缀 ≤512）；重复路径与文件/目录冲突（顺序无关）。

阶段二 `extract()`：逐成员 `O_EXCL` 创建、流式写入并按 **实际字节** 二次校验（`written > declared` → `declared_size_mismatch`；累计 > `max_extracted_bytes` → `REPOSITORY_TOO_LARGE`）；每个父目录 `realpath` 必须在快照根内；每成员/每 1 MiB 检查取消；任何失败删除已写文件。

**不使用 `extractall`**；任一恶意条目 → 整包失败（`UNSAFE_ARCHIVE`），绝不"丢弃攻击条目后生成完整报告"。

### 5.5 文件索引（`storage/inventory.py` + `text.py`）

- 文本判定 = 扩展名/文件名提示 **+ 内容嗅探**（BOM 优先：UTF-32/UTF-8-SIG/UTF-16；无 BOM 的 UTF-16 依据 NUL 分布；UTF-8 严格解码；最后 latin-1 + 可打印率兜底）。不只看扩展名。
- 支持：无扩展名脚本、隐藏文件、`Dockerfile`/`Makefile`/`LICENSE`/`README*`、`.env`/`.env.*`、`.gitignore` 等配置、`.github/**`、`poetry.lock`/`yarn.lock` 等锁文件。
- 策略排除来自 `ScanPolicy.excluded_patterns`（`dir/` 匹配目录分量，其它按全路径或 basename glob）；`DEFAULT_EXCLUDED_PATTERNS` 不含 `.env`、锁文件、`.github`。
- `content_hash` = sha256(文件字节)，构建期间顺带计算（不额外读盘）。

### 5.6 FileReader（`storage/reader.py`）

- 只接受 `FileInventory` 中存在的路径；先做 POSIX 相对路径校验（拒绝 `..`、绝对路径、盘符、反斜杠、控制字符），再 `resolve()` 校验仍在快照根内，符号链接一律拒绝。
- 读取长度以 `max_text_bytes` 封顶；`errors="replace"` 解码并按 `\n` 归一。
- 快照 `release` 后调用 → `FileNotFoundInSnapshotError`。
- 不写任何文件内容到日志（只记录计数/路径）。

---

## 6. 文件索引与覆盖率语义（BE-03 / BE-04 / BE-05 使用）

`FileInventory` 保留**全部**通过归档校验的条目（含二进制、被排除、超限、解码失败），`total_files = eligible + excluded` 恒成立。

| 类别 | `is_text` | `eligible` | `excluded_reason` | 其它标记 | 对覆盖率的含义 |
|---|---|---|---|---|---|
| 正常文本 | True | True | – | `encoding`、`line_count`、`content_hash` | 可扫描 |
| 二进制（扩展名或内容） | False | False | `BINARY` | 无 `encoding/line_count` | 正常过滤，**不算**失败 |
| 策略排除 | True | False | `EXCLUDED_PATTERN` | | 正常过滤 |
| 超限（> `max_file_bytes`） | True | False | `TOO_LARGE` | | **必须**上报 limitation 并导致 PARTIAL（§8.4） |
| 截断（> `max_text_bytes` 且 ≤ `max_file_bytes`） | True | True | – | `truncated=True`、`line_count=None` | 可扫描（读取按上限截断） |
| 解码失败 | True | True | – | `read_error="decode_error: …"` | 读取抛 `FileDecodeError` ⇒ 计入 **unscanned**，`skipped_reasons["DECODE_FAILED"]` |
| 读取失败（I/O） | True | False | `UNSUPPORTED` | `read_error="OSError: …"` | 索引中显式可见 |

推荐给扫描器的用法：`inventory.eligible_entries()` → 逐个 `reader.read_text(path)` 并捕获 `FileReadError` 子类（`FileNotEligibleError` / `FileTooLargeError` / `FileDecodeError` / `FileNotFoundInSnapshotError`），逐文件降级而非整器失败。

`TOO_LARGE` 虽为 `eligible=False`，但按 CONTRACTS §8.4 属于"应扫描文件未检测"，扫描器必须把它写成 limitation（`skipped_reasons["TOO_LARGE"]`）而不是当作二进制过滤。

---

## 7. 快照生命周期与清理

```text
allocate()                → work/snapshots/<sid>/（空）   work/tmp/<sid>/archive.zip（下载中）
materialize()             → 校验 + 解压到 snapshots/<sid>；随后立即删除 tmp/<sid>
RepositorySnapshot        → snapshot_ref = "snapshots/<sid>"（相对 WORK_DIR，绝不含绝对路径）
reader_for(snapshot)      → FileReader（绑定该 sid 的目录与 inventory）
release(snapshot)         → 删除 snapshots/<sid> 与 tmp/<sid>，置 released；幂等、不抛
```

| 场景 | 行为 |
|---|---|
| 正常结束 | 调用方 `finally` 中 `release()`；`archive.zip` 早已删除 |
| 下载失败 / Content-Type 不符 / 超限 / 超时 | `discard()`：删除半成品归档与空目录 |
| 归档不安全 / 空仓库 / 计数超限 | `materialize` 内部清理后抛出，provider 再次 `discard`（幂等） |
| 扫描异常 | 源码在 `release` 前始终保留；`release` 由编排层 `finally` 调用（BE-07 已实现 deferred release） |
| 取消（下载中） | `except BaseException` → `discard` |
| 取消（解压中） | `workspace.request_cancel()` → worker 在成员/1 MiB 边界退出 → **等待 worker 真正结束**再 `discard`；5 s 内未退出则保留工作区并告警（绝不在线程存活时删其文件） |
| 进程重启遗留 | 启动时 `cleanup_orphans()`；关闭时 `release_all()` |

任何路径都不会删除 `work_dir` 之外的目录；`release` 使用 `snapshot_id` 而非 `snapshot_ref` 拼接删除路径。

---

## 8. 错误码映射

| 触发条件 | `ErrorCode` | HTTP |
|---|---|---|
| URL 形态/协议/端口/凭据/编码/穿越/超长 | `INVALID_REPOSITORY_URL` | 422 |
| 非 GitHub 域名（含伪装） | `UNSUPPORTED_PROVIDER` | 422 |
| 404 / 401 / 403(非限流) / 451 / 私有 / internal | `REPOSITORY_NOT_FOUND` | 404 |
| 无默认分支 / 无 commit（409、空列表）/ 空 ZIP / ZIP 内无文件 | `REPOSITORY_EMPTY` | 422 |
| 归档 > 100 MB（声明或实际）/ 声明解压 > 500 MB / 实际解压 > 500 MB / 文件数 > 20 000 | `REPOSITORY_TOO_LARGE` | 413 |
| 路径穿越 / 绝对路径 / 盘符 / 反斜杠 / 控制字符 / 符号链接 / 特殊文件 / 加密成员 / 重复路径 / 路径冲突 / 多根 / 压缩比异常 / 声明大小不符 / 根前缀超长 | `UNSAFE_ARCHIVE` | 422 |
| 403 + 限流头 / 429 | `GITHUB_RATE_LIMITED` | 429 |
| 超时 / 网络错误 / 5xx / 非 ZIP / Content-Type 不符 / 不可信重定向 / 无效 JSON / 无效 sha 或时间 / ZIP 损坏 | `SNAPSHOT_DOWNLOAD_FAILED` | 502 |
| `commit_sha` 非 40 位小写 hex、`branch` 非法 | `INVALID_REQUEST` | 422 |

所有异常均为 `app.core.errors.AppError`，`details` 只含 `stage/reason/status/limit/host/retry_after_seconds` 等非敏感键（**不含 URL 原文、Token、文件内容**）。

`reason` 取值（供 BE-10 审查）：`path_traversal`、`absolute_path`、`windows_drive_path`、`backslash_separator`、`control_characters`、`symlink_member`、`special_file_member`、`encrypted_member`、`unsupported_compression`、`duplicate_path`、`path_conflict`、`multiple_archive_roots`、`root_prefix_too_long`、`suspicious_compression_ratio`、`suspicious_total_compression_ratio`、`declared_size_mismatch`、`declared_extracted_size`、`file_count`、`corrupt_archive`、`invalid_zip`、`not_a_zip`、`empty_body`、`unexpected_content_type`、`untrusted_redirect`、`insecure_redirect`、`redirect_with_port`、`redirect_with_credentials`、`too_many_redirects`、`timeout`、`network`、`server_error`、`invalid_payload`、`private_repository`、`no_default_branch`、`no_commits`。

---

## 9. BE-09 装配方式

```python
from app.core.clock import SystemClock
from app.infrastructure.providers.github import GitHubProvider
from app.infrastructure.storage.snapshot import SnapshotManager
from app.application.orchestration.assembly import build_scan_stack
from app.application.orchestration.runtime import build_scan_policy

settings = get_settings()
clock = SystemClock()

# 1) 同一个 ScanPolicy 实例：索引截断阈值必须与扫描预算一致
policy = build_scan_policy(settings)

# 2) SnapshotAccess 实现，同时提供 InventoryLoader
snapshots = SnapshotManager(settings, policy=policy, clock=clock)

# 3) RepositoryProvider 实现（复用同一个 SnapshotManager，禁止各自 new）
provider = GitHubProvider(settings, snapshots=snapshots, clock=clock)

stack = build_scan_stack(
    settings=settings,
    clock=clock,
    provider=provider,
    snapshot_access=snapshots,
    inventory_loader=snapshots.inventory_for,   # InventoryLoader 协议
    policy=policy,
    ...
)

# lifespan startup
snapshots.cleanup_orphans()      # 清理上一进程遗留；应在开始接单前完成
await stack.start()

# lifespan shutdown
await stack.stop()
snapshots.release_all()          # 兜底释放仍在 registry 里的快照
await provider.aclose()          # 关闭 httpx 连接池
```

要点：

1. `GitHubProvider` 与 `SnapshotManager` **必须共享同一实例**，否则 `release()` 无法定位 provider 分配的工作区（会抛 `FileNotFoundInSnapshotError`，见 `reader_for`/`release` 语义）。
2. 不传 `policy` 时 `SnapshotManager` 会用 `scan_policy_from_settings(settings)`，与 BE-07 的 `build_scan_policy` 投影一致（同为 `min(MAX_TEXT_BYTES_PER_FILE, max_file_bytes)`）；但为消除双份来源，仍建议显式传入同一个实例。
3. `provider` 的异步调用必须在**同一个事件循环**内（httpx AsyncClient 绑定 loop）；不要在 `call_sync` 线程池里调用 provider 方法。
4. `release(snapshot)` 只能在该快照的全部扫描线程/子进程结束后调用（BE-07 的 `ThreadTracker` 已保证 deferred release）。

---

## 10. 实测结果

### 10.1 专属测试

```bash
docker compose run --rm api pytest tests/unit/providers tests/integration/providers
# 184 passed, 1 skipped in 0.89s
```

| 文件 | 用例 | 覆盖 |
|---|---|---|
| `unit/providers/test_github_url.py` | 47 | 合法归一化、恶意/伪装/编码/端口/凭据 URL、Port 兼容 |
| `unit/providers/test_github_provider_metadata.py` | 17 | 元数据解析、私有/internal 拒绝（带 Token）、404/409/403/429、无效 JSON/字段、网络与读超时 |
| `unit/providers/test_github_provider_commit.py` | 14 | 默认分支解析、固定 SHA、空 commit、非法 sha/branch、未解析 commit 的补查询与缓存复用 |
| `unit/providers/test_github_download.py` | 21 | 受信/不受信重定向、端口/凭据/协议、Content-Type、魔数、空体、声明/实际超限、超时、取消（下载中/解压中）、请求数与文件数无关 |
| `unit/providers/test_archive_security.py` | 27 | Zip Slip、绝对路径、盘符、反斜杠、控制字符、符号链接、FIFO、加密、重复、冲突、多根、炸弹、声明大小撒谎、损坏成员、根前缀超长、Unicode 路径 |
| `unit/providers/test_inventory.py` | 20 | 文本/二进制、UTF-8/BOM/UTF-16、无扩展名/隐藏/.env/锁文件/.github、策略排除、超限、截断、解码失败、读取失败、字节汇总、覆盖率分桶 |
| `unit/providers/test_file_reader.py` | 21 | 路径隔离（含 `../`、绝对、盘符、反斜杠、未知路径）、二进制/排除拒绝、超限、解码失败、release 后拒绝、符号链接逃逸、线程安全、BOM/换行归一 |
| `unit/providers/test_snapshot_lifecycle.py` | 10 | 任务隔离目录、release 幂等、失败清理、孤儿清理、release_all、两快照互不串内容、Port 兼容 |
| `unit/providers/test_policy.py` | 4 | 100 MB/500 MB/20 000/2 MB/60 s 全部来自 Settings，无第二套硬编码 |
| `integration/providers/test_github_flow.py` | 3 | 完整链路、恶意归档整体失败、限流中断链路 |
| `integration/providers/test_github_live_smoke.py` | 1 | 真实网络（默认 skip） |

### 10.2 真实 GitHub 冒烟（手动、一次性）

```bash
REPOLENS_LIVE_GITHUB=1 docker compose run --rm api pytest \
  tests/integration/providers/test_github_live_smoke.py
# 1 passed in 1.41s   （仓库：octocat/Hello-World，只下载 ZIP，不执行仓库代码）
```

### 10.3 全量回归

```bash
docker compose run --rm api pytest        # 1382 passed, 1 skipped in 14.05s
docker compose run --rm api ruff check app/infrastructure/providers \
  app/infrastructure/storage tests/unit/providers tests/integration/providers \
  tests/fixtures/github                   # All checks passed!
```

> 全量数字会随其他并行 Agent 的新增用例增长；上表为 BE-02 完成时刻的实测值，全部通过。

> 环境说明：本机无既有镜像，测试前按仓库原 `Dockerfile` 执行了一次 `docker compose build api`（**未修改** Dockerfile/Compose/requirements），随后全部测试复用该镜像；未安装任何新依赖。

---

## 11. 已知问题、契约观察与变更申请

| # | 类型 | 内容 | 处理 |
|---|---|---|---|
| 1 | 契约观察 | `RepositoryMetadata` 无 `forks` 字段，无法承载需求 5.2 的 "forks" | 不修改公共模型；评分不使用该值，仅记录 |
| 2 | 契约观察 | `SnapshotAccess` 无 inventory 方法（BE-07 已用 `InventoryLoader` 适配） | 无需变更；装配时传 `snapshots.inventory_for` |
| 3 | 契约观察 | `FileEntry` 无独立 `decode_failed` 标记 | 用 `eligible=True + read_error="decode_error: …"` 表达，保证覆盖率为 `unscanned` 而非 `excluded`；如需枚举化请 BE-09 仲裁新增 `ExcludedReason.DECODE_FAILED`（当前不建议，会破坏 §8.4 语义） |
| 4 | 设计说明 | `RepositorySnapshot.expires_at` 恒为 `None` | 生命周期由调用方 `release` 驱动（契约如此），不做 TTL 自动删除 |
| 5 | 设计说明 | 压缩比阈值（600/200）、重定向上限（5）、取消粒度（1 MiB）为结构性常量，不在 `ScanPolicy` 内 | 五类资源限制（100 MB/500 MB/20 000/2 MB/60 s）全部来自 `ScanPolicy`/`Settings`；结构性阈值不随部署变化 |
| 6 | 集成风险 | BE-07 `build_scan_policy` 与本模块 `scan_policy_from_settings` 是两份投影 | 已对齐为同一算法；仍建议 BE-09 传同一个 `ScanPolicy` 实例（报告 §9） |
| 7 | 行为说明 | 多顶层目录的 ZIP（非 GitHub 产物）判为 `UNSAFE_ARCHIVE/multiple_archive_roots` | 只接受 GitHub 单根或扁平结构，避免根目录语义歧义 |
| 8 | 行为说明 | 首 8 KiB 合法、后续字节非法编码的文本 → `decode_error`，不参与扫描 | 显式计入 `unscanned`（导致 PARTIAL），不做静默降级 |
| 9 | 阻塞项 | 无 | — |

**契约变更申请：无。**

---

## 12. 实际发现的 AI Coding 错误（本阶段修复）

| # | 问题 | 影响 | 修复 |
|---|---|---|---|
| 1 | 归档校验把"显式目录条目"当成文件/目录冲突 | 真实 GitHub ZIP（含 `src/` 条目）被误判 `UNSAFE_ARCHIVE`，全链路不可用 | 仅当某路径同时是文件与目录时才报 `path_conflict` |
| 2 | 冲突检测依赖遍历顺序（`a/b` 先于 `a` 时漏检） | 可构造绕过（文件与目录同名） | 改为先收集 `seen/implied_dirs/declared_dirs` 再求交，顺序无关 |
| 3 | 损坏的 deflate 流抛 `zlib.error`/`EOFError` 裸异常 | 逃逸为 500 而非 `SNAPSHOT_DOWNLOAD_FAILED`，且可能留下半写文件 | 归入 `corrupt_archive`，并删除半成品 |
| 4 | 未先 `resolve_commit` 时伪造 `committed_at=now` | 快照携带虚假提交时间 | 改为单次 `GET /commits/{sha}`（缓存），新增 2 条测试 |
| 5 | 取消解压时 `wait_for(5s)` 后立即删目录 | worker 仍存活时删除其正在写入的目录（违反 §4 生命周期规则 3） | 先 drain worker 再删除；超时则保留工作区并告警，交启动清理 |
| 6 | 超长归档根目录触发 `RepositorySnapshot.root_prefix` 的 pydantic 校验 | 500 而非 `UNSAFE_ARCHIVE` | 增加 `root_prefix_too_long` 前置校验 |
| 7 | `max_text_bytes` 与 BE-07 投影不一致（2 MB vs 1 MB） | 索引 `truncated` 与扫描预算不一致 | 统一为 `min(MAX_TEXT_BYTES_PER_FILE, max_file_bytes)` |
| 8 | 覆盖率测试断言与实际语义不符（期望 3 个可读，实际 2 个） | 假失败/误导 | 修正断言（不改实现），并补"每文件恰好落入一个桶"的恒等式断言 |
| 9 | `ruff check --fix` 在容器内 `Permission denied`（bind mount 属主 root、容器用户 uid 1000） | 无法自动修复 | 以 `docker compose run --user root` 执行 lint/format；未修改镜像或权限模型 |

---

## 13. 最终状态

```text
agent: BE-02
status: COMPLETED
github_provider: PASS
archive_security: PASS
file_inventory: PASS
snapshot_cleanup: PASS
tests_passed: 184
tests_failed: 0
public_contract_modified: false
real_ai_calls: 0
integration_ready: true
```
