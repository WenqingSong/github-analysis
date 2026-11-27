# RepoLens 后端模块所有权（BE-01 → BE-10）

> 目的：让 BE-02 … BE-08 在 BE-01 完成后**立即并行**开发，且不产生合并冲突或契约漂移。
> 规则：**只能写自己拥有的目录**；公共契约只读；跨边界需求走变更申请。

---

## 1. 冻结的公共基线（BE-01 所有，只读）

下列路径在 BE-01 交付后进入冻结状态。任何修改必须由 BE-09 统一执行（或书面授权）。

```text
backend/app/domain/enums.py
backend/app/domain/models/**            # 全部公共模型
backend/app/domain/ports/**             # 全部端口 Protocol
backend/app/domain/scoring/constants.py # 评分常量（冻结数值）
backend/app/domain/scoring/deduction.py # 扣分参考实现（唯一算术语义）
backend/app/domain/scoring/__init__.py
backend/app/domain/rules/canonical.py   # 指纹唯一实现
backend/app/domain/rules/__init__.py
backend/app/core/**                     # config / errors / limits / logging / versions / clock
backend/app/api/schemas/**              # HTTP DTO 与 SSE 帧格式
backend/tests/conftest.py
backend/tests/factories/**              # 公共 Factory
backend/tests/fakes/**                  # 公共 Fake
backend/tests/contracts/**              # 契约测试（BE-10 可扩展，业务 Agent 不改）
backend/requirements*.txt / requirements.lock
backend/pyproject.toml
backend/Dockerfile
docker-compose.yml
Makefile
.env.example
.gitignore / .dockerignore
docs/development/CONTRACTS.md
```

允许的"新增式"修改（不破坏契约）：

- 在 `backend/app/domain/scanners/<your_dir>/` 下新增模块；
- 在 `backend/tests/unit/<module>/`、`backend/tests/integration/<module>/` 下新增测试；
- 在 `backend/tests/fixtures/<module>/` 下新增离线数据；
- 在业务目录内新增 `__init__.py` 导出。

禁止的修改：

- 改任何公共模型的字段名/类型/默认值/校验；
- 改枚举成员或值；
- 改端口方法签名（含参数名、返回类型、同步性）；
- 改评分常量或扣分公式；
- 改错误码取值或 HTTP 映射；
- 在自己模块内私建"第二套"模型/枚举（复制粘贴式分叉）。

---

## 2. 目录所有权

| Agent | 可写目录（唯一） | 对应测试目录 |
|---|---|---|
| **BE-01** | `app/domain/{enums.py,models,ports,scoring(常量),rules/canonical.py}`、`app/core/**`、`app/api/schemas/**`、`tests/{conftest.py,factories,fakes,contracts}`、工程与容器文件 | `tests/contracts` |
| **BE-02** | `app/infrastructure/providers/**`（GitHub REST）、`app/infrastructure/storage/**`（归档/快照/文件索引） | `tests/unit/providers`、`tests/integration/providers` |
| **BE-03** | `app/domain/scanners/technology/**`、`app/domain/scanners/completeness/**`、`app/domain/scanners/platform/**` | `tests/unit/scanners_completeness`、`tests/unit/scanners_platform`、`tests/unit/scanners_technology` |
| **BE-04** | `app/domain/scanners/portability/**`、`app/domain/scanners/security/**`、`app/infrastructure/security/**`（gitleaks 适配、Redactor）、`app/domain/rules/` 下的**新增**别名表文件（不得改 `canonical.py`） | `tests/unit/scanners_portability`、`tests/unit/scanners_security`、`tests/integration/security` |
| **BE-05** | `app/domain/rules/aggregation/**`、`app/domain/scoring/` 下**新增**文件（不得改 `constants.py`/`deduction.py`） | `tests/unit/aggregation`、`tests/unit/scoring` |
| **BE-06** | `app/infrastructure/persistence/**`、`app/infrastructure/cache/**` | `tests/integration/persistence` |
| **BE-07** | `app/application/orchestration/**`、`app/application/services/**`、`app/api/routes/**` | `tests/unit/orchestration`、`tests/integration/api` |
| **BE-08** | `app/application/ai/**`、`app/application/export/**`、`app/infrastructure/llm/**` | `tests/unit/ai`、`tests/unit/export` |
| **BE-09** | `app/main.py`、`app/api/router.py`、`app/api/deps.py`（最终装配）、集成配置 | `tests/integration` |
| **BE-10** | 只读；可在 `tests/` 下新增审查/系统测试，缺陷以报告形式提交 | — |
| **BE-11** | `app/infrastructure/llm/` 下的真实 Provider 实现 + 配置项申请 | `tests/integration/ai_real`（默认 skip） |

---

## 3. 公共文件冲突矩阵

| 文件 | 冲突风险 | 处理方式 |
|---|---|---|
| `app/api/router.py` | **高**：每个 Agent 都想注册路由 | BE-09 独占。Agent 只提交"路由模块 + 一行 include"需求，不自行修改 |
| `app/api/deps.py` | **高**：DI 依赖 | BE-09 独占。Agent 在自己的路由内使用 `Depends`，不改 deps 签名 |
| `app/main.py` | **高**：lifespan/中间件 | BE-09 独占。BE-07 的队列启动、BE-06 的 stale task 恢复通过 BE-09 接入 |
| `app/services` 类文件（`pipeline` 等） | **高**：编排逻辑与评分逻辑混写 | `application/orchestration/` 属 BE-07；评分逻辑必须在 `domain/rules/aggregation`（BE-05），禁止内联 |
| `requirements*.txt` | 中：新增依赖 | 只有 BE-01/BE-09 可改；Agent 在交付说明中列出所需依赖 |
| `tests/conftest.py` | 中：新增 fixture | BE-01 独占；Agent 在自己的测试目录内定义局部 fixture |
| `app/domain/rules/canonical.py` | 高：去重语义 | BE-01 独占；BE-04 的规则族别名表放在自己目录并显式传入 `rule_family` |
| `app/infrastructure/persistence/` | 中：多表需求 | BE-06 独占。BE-07/08 需要新表时提需求，不自行建表/改 ORM |
| `docs/development/CONTRACTS.md` | 高：契约漂移 | 变更申请 → BE-09 统一编辑 |
| `docker-compose.yml` / `Dockerfile` | 中 | BE-01/BE-09 |

---

## 4. 变更申请流程

1. 在交付说明中写明：受影响模型/端口、为什么现有契约不足、对已实现模块的兼容性影响。
2. BE-09 评估：优先"新增字段（带默认值）/新增端口方法（带默认实现）/新增枚举成员"。
3. 破坏性变更（改名、改类型、改语义）必须同步更新 `CONTRACTS.md`、契约测试、全部调用方。
4. 未经批准，不得通过 `model_copy`/`dict` 绕过公共模型校验。

---

## 5. 各 Agent 的独立开发与测试方式

| Agent | 立即可用的替身/数据 | 独立完成的判定 |
|---|---|---|
| BE-02 | `respx` 录制响应 + `FakeRepositoryProvider`；无需真实网络 | 用固定 JSON 构造 `RepositoryMetadata`/`CommitInfo`/`RepositorySnapshot`/`FileInventory`，异常路径（404/限流/超大/不安全归档）全覆盖 |
| BE-03 | `make_inventory()` + `InMemoryFileReader`；不需要 ZIP/网络 | 四个场景仓库（fullstack-python / windows-only / library / docs-only）产出确定 `ScannerResult` |
| BE-04 | `FakeSecretEngine` + `make_inventory`；gitleaks 真实调用标 `@pytest.mark.slow` | 脱敏、去重（`sources` 合并）、`EngineStatus.UNAVAILABLE` 降级均有用例 |
| BE-05 | `make_finding()` 批量数据 + `make_coverage()` | 顺序无关性、同规则封顶、维度不适用、安全封顶、`provisional` 全覆盖 |
| BE-06 | `FakeReportStore` 对照实现 + `tmp_path` sqlite | 原子写入、不可变历史、分页排序、`fail_stale_active` 均实测 |
| BE-07 | `FakeScanPipeline`/`FakeScanner` + `TestClient` | 202 受理、状态查询、SSE 终态回放、取消、队列满、重启恢复 |
| BE-08 | `FakeLLMProvider`（success/malformed/timeout/error）+ `make_report()` | Mock 标识、引用真实 finding、schema 校验失败降级、导出格式 |
| BE-09 | 全部真实实现 | 端到端：URL → 任务 → 报告 → AI → 导出 |
| BE-10 | 只读 + 独立测试 | 契约测试 + 安全不变量审查（路径穿越、脱敏、私有仓库拒绝） |

必须遵守：**默认测试不联网**（`respx` 或替身），SQLite 用 `tmp_path`，AI 全 mock，fixture 不含真实密钥。

---

## 6. 集成顺序建议

```text
BE-02 (provider+index)
   ├─► BE-03 (完整度/平台)  ─┐
   ├─► BE-04 (路径/敏感)    ─┤
   └─► BE-05 (聚合/评分)    ─┼─► BE-07 (编排+API) ─► BE-08 (AI+导出) ─► BE-09 ─► BE-10 ─► BE-11
   BE-06 (持久化)           ─┘
```

BE-05 与 BE-07 的接口衔接点：`AggregationOutcome` + `ScoreInput` + `ScanContext`；BE-07 不要自行计算分数，BE-05 不要接触 Store。

---

## 7. 交付前检查（每个 Agent）

```bash
make lint          # ruff check app tests
make test          # docker compose run --rm api pytest
```

- 不得降低既有测试数量或删除契约测试；
- 新增公共可见行为必须补测试；
- 不得引入新的基础设施（Redis/Celery/RabbitMQ/PostgreSQL/MySQL/Alembic）；
- 不得修改 `docs/development/BACKEND_RESEARCH.md`（BE-00 交付物）。

---

## 8. Git 约定

- 不创建/切换分支，不执行 `commit`/`push`，除非获得明确指令；
- 不修改 `.cnb.yml`；
- 保留 `docs/development/BACKEND_RESEARCH.md` 原文。
