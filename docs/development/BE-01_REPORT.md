# BE-01 实施报告：公共契约冻结与工程初始化

- 日期：2026-11-26
- 角色：BE-01（公共契约与工程骨架）
- 架构基线：V1.0，**未修改**（`architecture_changed: false`）
- 业务功能：**未实现**（仅公共契约、真实健康检查、测试基础设施）

---

## 1. 结论摘要

| 项 | 结果 |
|---|---|
| 工程可运行 | ✅ 镜像构建成功，容器 healthy |
| 契约可导入 | ✅ 21 枚举 / 40 模型 / 19 端口全部可导入且自校验 |
| 测试 | ✅ **298 passed / 0 failed / 0 skipped**（1 条第三方 DeprecationWarning） |
| Lint | ✅ `ruff check` 0 问题；`ruff format --check` 97 文件已格式化 |
| 健康检查 | ✅ `GET /api/v1/health` → HTTP 200，DB 与 gitleaks 均 `ok` |
| OpenAPI | ✅ `GET /openapi.json` → 200，仅包含真实实现的 `/api/v1/health` |
| 真实 AI 调用 | 0（`AI_MODE=mock`，另有静态检查测试保障） |
| 可并行 | ✅ BE-02…BE-08 全部 READY |

---

## 2. 实际创建的文件

### 2.1 应用代码（`backend/app/`，68 个 `.py`）

```text
app/
├── main.py                      # create_app：CORS、request_id、统一异常、lifespan、路由装配
├── api/
│   ├── deps.py                  # get_settings_dep / get_clock / current_request_id
│   ├── router.py                # API_PREFIX + 唯一注册点（含 RESERVED 路由清单注释）
│   ├── routes/health.py         # 真实健康检查（sqlite + gitleaks 探测）
│   └── schemas/
│       ├── common.py            # ApiEnvelope[T]（code/message/data/request_id）
│       ├── health.py            # HealthDTO / ComponentCheck / GitleaksCheck
│       ├── scans.py             # CreateScanRequest / ScanAcceptedData
│       ├── reports.py           # 报告读模型别名 + 分页
│       ├── findings.py          # FindingQueryParams（page/page_size/过滤）
│       ├── ai.py                # CreateAIAdviceRequest
│       └── sse.py               # SSE 帧格式化 + 响应头
├── application/{services,orchestration,ai,export}/   # 空包（分别归 BE-07 / BE-08）
├── domain/
│   ├── enums.py                 # 21 个公共枚举
│   ├── models/                  # common, repository, snapshot, technology,
│   │                            # risk, scoring, scanning, aggregation, task, report, ai
│   ├── ports/                   # files, repository, scanner, scoring, persistence, llm, support
│   ├── rules/canonical.py       # 指纹/规则族唯一实现
│   ├── rules/aggregation/       # 空包（BE-05）
│   ├── scoring/{constants,deduction}.py
│   └── scanners/{technology,completeness,platform,portability,security}/  # 空包
└── infrastructure/{providers,storage,persistence,cache,security,llm}/     # 空包
```

### 2.2 测试（`backend/tests/`，28 个 `.py`，18 个测试文件）

| 文件 | 覆盖内容 |
|---|---|
| `contracts/test_enums_frozen.py` | 验收 #1：全部枚举值、终态/活动分区、禁用历史状态名 |
| `contracts/test_models_importable.py` | #2：模型可导入、frozen、extra=forbid、无 `Any` 字段、Page 一致性 |
| `contracts/test_identity_and_time.py` | #3：UUID、UTC-aware、`Z` 序列化、sha 格式、缓存键确定性 |
| `contracts/test_path_contract.py` | #4：POSIX 相对路径 15 个非法样本 + FileEntry 一致性 |
| `contracts/test_coverage_contract.py` | #5：覆盖率计数恒等式、COMPLETE 约束、比率序列化 |
| `contracts/test_scoring_contract.py` | #6/#7：部分扫描禁分数、权重/基础扣分/系数、规则封顶顺序无关、安全闸 59、等级边界、精度 |
| `contracts/test_ai_contract.py` | #9/#10：默认 mock、simulated 标识、real 未配置不可用、finding 引用 |
| `contracts/test_api_envelope.py` | #11/#12：封套结构、25 个错误码、HTTP ≥400 映射 |
| `contracts/test_sse_contract.py` | SSE 帧格式、终态必带 report_id、心跳、progress 边界 |
| `contracts/test_ports_and_fakes.py` | #13：19 个端口 ↔ 测试替身 `isinstance` 兼容 |
| `contracts/test_gitleaks_binary.py` | #14：二进制存在、版本等于 pin、`--help` 可用 |
| `contracts/test_no_real_ai.py` | #15：AST 扫描禁止 LLM SDK/供应商域名、默认 mock |
| `unit/test_deduction_math.py` | Decimal 精度、按规则封顶、排列不变、下限 0、封顶边界 |
| `unit/test_fingerprint.py` | 指纹确定性、跨引擎等价、忽略行号/严重级、路径敏感 |
| `unit/test_redaction.py` | 日志脱敏、Evidence 强制 redacted、拒绝 raw_secret、行号约束 |
| `integration/test_health.py` | 真实 200、request_id 透传/生成、checks 真实状态 |
| `integration/test_error_envelope.py` | 404/405/422/404(AppError)/500 全部封套化 |
| `integration/test_openapi.py` | OpenAPI 可用、不含假业务路由 |

### 2.3 工程与容器（仓库根 / `backend/`）

```text
backend/requirements.txt        # 6 个直接依赖，精确版本
backend/requirements-dev.txt    # 4 个开发依赖
backend/requirements.lock       # pip freeze 全量 32 个包
backend/pyproject.toml          # 元数据 + ruff + pytest（asyncio_mode=auto）
backend/Dockerfile              # 两阶段：gitleaks（checksum 校验）+ python:3.12-slim
docker-compose.yml              # 单服务 api，8 个 bind mount/volume，env_file optional
Makefile                        # build/up/down/test/lint/fmt/shell/logs/check
.env.example / .gitignore / .dockerignore
```

未创建/未修改：`.cnb.yml`、`docs/development/BACKEND_RESEARCH.md`（原文保留）。

---

## 3. 实际安装的依赖（镜像内实测）

| 包 | 版本 | 约束 |
|---|---|---|
| Python | **3.12.16** | `python:3.12-slim` |
| fastapi | 0.129.2 | `>=0.115,<0.130` |
| uvicorn[standard] | 0.39.0 | `>=0.30,<0.40` |
| pydantic | 2.14.4 | `>=2.9,<3` |
| pydantic-settings | 2.16.3 | `>=2.4,<3` |
| SQLAlchemy | 2.1.9 | `>=2.0.30,<2.2` |
| httpx | 0.28.1 | `>=0.27,<0.29` |
| pytest | 8.4.2 | `>=8.2,<9` |
| pytest-asyncio | 1.5.0 | `>=1.0,<2` |
| respx | 0.23.1 | `>=0.21,<0.24` |
| ruff | 0.17.6 | `>=0.6,<1` |
| gitleaks | **8.30.1** | 固定版本 + sha256 校验（`GITLEAKS_VERSION`） |

`pip check`：`No broken requirements found.` 全量解析见 `backend/requirements.lock`。

---

## 4. Docker 构建结果

| 步骤 | 结果 |
|---|---|
| `docker compose config -q` | PASS（含 `env_file.required: false`） |
| `docker compose build api` | **PASS**，镜像 `repolens-api:dev`，约 356 MB |
| gitleaks 阶段 | 下载 tar.gz + `checksums.txt`，`sha256sum -c` 通过，`gitleaks version` = 8.30.1 |
| 运行阶段 | 非 root 用户 `app`(uid 1000)、`TZ=UTC`、`LANG=C.UTF-8`、单 worker、8000 端口 |
| 健康检查 | 容器内 `HEALTHCHECK` 使用 python urllib 探测 `/api/v1/health`，状态 healthy |

构建过程中修正：初版下载名 `gitleaks.tar.gz` 与 checksums 中的 `gitleaks_8.30.1_linux_x64.tar.gz` 不一致导致 `sha256sum -c` 失败 → 改为按官方文件名保存后再校验。**校验未被跳过或弱化。**

---

## 5. 公共契约清单

| 类别 | 数量 | 位置 |
|---|---|---|
| 枚举 | 21（10 冻结基线 + 11 辅助） | `app/domain/enums.py` |
| Pydantic 模型 | 40（含 `DomainModel` 基类与 `Page[T]`） | `app/domain/models/**` |
| 运行时类型 | `ScanContext`（dataclass）、`CancellationToken`、`FindingQuery`、`Page` | 同上 / ports |
| 端口 | 19 | `app/domain/ports/**` |
| 错误码 | 25 | `app/core/errors.py` |
| 配置项 | 27 | `app/core/config.py` |
| 冻结常量 | 权重 4 / 基础扣分 5 / 系数 3 / 上限 2 / 阈值 4 / 版本 7 | `scoring/constants.py`、`core/versions.py` |
| 评分辅助函数 | 10 | `scoring/deduction.py` |
| API 路由 | 1 真实（health）+ 13 预留契约 | `app/api/router.py` |

评分语义冻结要点：维度权重 30/20/20/30、基础扣分 40/20/8/3/0、系数 1.0/0.5/0.0、同规则累计 ≤ 2×最高单次、CRITICAL+HIGH 安全闸 59、`ROUND_HALF_UP` 取整、不完整覆盖 `final_score=null / UNKNOWN / provisional`、不适用维度重新归一化、无适用维度不得满分。全部有测试断言。

---

## 6. 契约缺口解决结果

| 类别 | 数量 | 状态 |
|---|---|---|
| BLOCKER（GAP-001…008） | 8 | 全部 RESOLVED |
| REQUIRED（GAP-009…019） | 11 | 全部 RESOLVED（GAP-013/016/017 为实现待对接，契约已闭合） |
| RECOMMENDED（GAP-020…025） | 6 | 全部 RESOLVED（GAP-020 明确"不做回放"） |
| OPEN | 0 | — |

逐条状态见 `CONTRACTS.md` §12。

BE-00 的决策项 D1（不适用维度权重）、D2（总分等级）、D4（强制重扫）已由本阶段规范直接冻结，无需再决策；D3/D5/D6 按 BE-00 建议值落地（可选 token、无 SSE 回放、Provider 无关抽象）。

---

## 7. 实际执行的验收命令与结果

```bash
docker compose build api                                  # PASS（356MB）
docker compose run --rm api python --version              # Python 3.12.16
docker compose run --rm api pip check                     # No broken requirements found.
docker compose run --rm api gitleaks version              # 8.30.1
docker compose run --rm api pytest                        # 298 passed, 1 warning
docker compose run --rm api ruff check app tests          # All checks passed!
docker compose run --rm api ruff format --check app tests # 97 files already formatted
docker compose up -d api                                  # container healthy
curl /api/v1/health                                       # HTTP 200，status=ok
curl /openapi.json                                        # HTTP 200，paths=['/api/v1/health']
```

`make lint` = ruff check；`make test` = `docker compose run --rm api pytest`（已实测通过）。

测试统计：**298 passed / 0 failed / 0 skipped**。唯一 warning 为 starlette `TestClient` 的 `anyio.abc.BlockingPortal` DeprecationWarning（第三方，未屏蔽）。

---

## 8. 已发现并修复的问题

| # | 问题 | 修复 |
|---|---|---|
| 1 | gitleaks 镜像构建：校验文件名与下载名不一致，`sha256sum -c` 失败 | 下载为官方原始文件名后再校验，未降低校验强度 |
| 2 | `AIMode.MOCK` 不存在（枚举成员为小写 `mock`），`Settings` 导入即 `AttributeError` | 统一成员名 = 序列化值，全仓修正 |
| 3 | 循环导入：`models.scoring` → `scoring` 包 `__init__` → `deduction` → `models.scoring` | `deduction.py` 对模型仅 `TYPE_CHECKING` 导入，运行期依赖只剩 enums/constants |
| 4 | 跨引擎指纹测试前提错误（`SEC_AWS_ACCESS_TOKEN` 归一为 `sec-aws-access-token`，与 gitleaks 族不同） | 明确"规则族别名映射由 BE-04 维护"，测试改为验证同名族等价 + 异族隔离 |
| 5 | `Finding.id` 由 fingerprint 派生，导致"同语义不同评级"的实体 ID 相同 | Factory 的 ID 种子加入 severity/confidence/occurrence，体现"实体 ID ≠ 指纹" |
| 6 | 日志脱敏正则 `\bpassword\b` 无法匹配 `DB_PASSWORD=`（`_` 是单词字符） | 改为可带前后缀的凭证名模式，保留变量名、擦除值 |
| 7 | 脱敏正则修复时误写 `{{4,}}`（正则量词双重花括号） | 修正为 `{4,}`，并补测试断言 |
| 8 | 5 个测试初始失败（封顶断言期望值错误、无意义断言、元数据边界错放在 LLMResponse 上、缺 `import types`） | 逐个修正断言；删除无意义测试，避免"假通过" |
| 9 | ruff 59 项（I001/F401/UP035/C420/SIM/RUF022 等） | `--fix` 修复 51 项；手工处理 SIM102；UP017/UP046 显式忽略并写入 pyproject 说明 |
| 10 | 17 个文件格式不统一 | `ruff format` 统一，复跑 lint/test 全绿 |

---

## 9. 契约偏差与说明（诚实记录）

1. `AIMode` / `ScannerStatus` 的**成员名**为小写（`AIMode.mock`、`ScannerStatus.success`），序列化值完全符合冻结定义；`RepositoryProviderName.GITHUB` / `ScanEventType.STARTED` 保留可读成员名（值仍为 `github` / `scan.started`）。
2. `Evidence` 增加了可选 `evidence_hash`（BE-00 建议项），仍禁止任何明文字段；`redacted` 强制为 `True`。
3. `FileEntry` 在必填字段之外增加 `read_error`，用于区分"解码失败"与"被排除"。
4. `ScanTask.error_code` 为字符串（取 `ErrorCode` 的 value），以避免 domain 依赖 `core.errors`；类型与取值由 CONTRACTS §6.4 约束。
5. `Finding.evidence` 至少 1 条：缺失文件类风险以 `file_path=None` 的 Evidence 表达（无行号/无片段）。
6. `RemediationItem.priority` 复用 `Severity`（未新增 Priority 枚举）。
7. `Page` / `ApiEnvelope` 仍使用 `typing.Generic`（未用 PEP 695 语法），ruff `UP046` 已显式忽略。
8. 健康检查为 `def`（线程池执行），避免同步 sqlite 探测阻塞事件循环。

---

## 10. 遗留事项（非 BE-01 范围）

| 项 | 归属 | 说明 |
|---|---|---|
| GitHub Provider / 归档 / 索引 | BE-02 | 端口与模型已冻结，`infrastructure/providers`、`storage` 为空 |
| 四类 Scanner | BE-03 / BE-04 | `domain/scanners/*` 为空包；gitleaks **检测行为**未验证（仅验证安装与版本） |
| 聚合与评分引擎 | BE-05 | 仅冻结常量、参考算术、输入输出类型 |
| ORM / 迁移 / 缓存表 | BE-06 | 契约已定；`alembic` 未引入（按规范用 `create_all` + 版本表） |
| 编排 / 队列 / SSE 端点 | BE-07 | lifespan 中"重启遗留任务置 FAILED"为 TODO 注释，等待 `ScanTaskStore` |
| AI Mock 服务 / 导出 | BE-08 | `LLMProvider`、`AIAdvice` 已冻结，Mock 服务未实现 |
| `tests/fixtures/{github,repos,llm}` | BE-02/04/08 | 目录与 README 已就位，数据待各 Agent 填充 |
| 真实 LLM Provider | BE-11 | `real` 模式当前必返回不可用，不会静默回退 mock |

---

## 11. 是否可以启动七个并行 Agent

**可以。** 判定依据：

1. `from app.domain.models import *` / `from app.domain.ports import *` 可用，全部模型自校验、全部端口可 `isinstance`；
2. 公共 Factory（31 个）、Fake（16 个）与 `conftest` fixture 可直接供 BE-02…BE-08 复用；
3. 每个业务目录已存在（空包），所有 Agent 的写路径互不重叠；
4. 契约测试锁定了枚举、模型、端口、评分、SSE、错误码，任一 Agent 破坏契约会立即红；
5. 容器内 `pytest` 1 秒内完成，`make test` 可直接作为各 Agent 的自检入口；
6. `docker compose up -d api` 常驻可用，BE-07/08 可就地联调。

放行条件：各 Agent 必须遵守 `AGENT_OWNERSHIP.md`（只写自有目录、公共契约只读、变更走申请）。
