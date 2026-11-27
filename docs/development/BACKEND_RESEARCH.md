# RepoLens 后端工程实施预研报告

- 文档编号：BE-00
- 版本：v1.0
- 状态：调研完成，未初始化工程，未编写业务代码
- 架构基线：已冻结，本报告不作任何修改建议

---

## 1. 基础环境摘要

采集时间 2026-11-26，工作区 `/workspace`，命令均为只读查询。

### 1.1 工作区

| 项 | 实测值 |
|---|---|
| 工作目录 | `/workspace` |
| 现有文件 | 仅 `.cnb.yml`、`.git/`，无任何源码 |
| 本地 Git | 是，分支 `main`，1 个提交（`dd676ba`），remote 指向 `cnb.cool/framework-station/github-analysis` |
| 未提交改动 | 无 |

`.cnb.yml` 仅定义 GoLand 开发环境与 docker 服务，无业务含义。工作区为纯净状态，符合"不初始化正式工程"的前提。

### 1.2 工具版本

| 工具 | 实测结果 | 说明 |
|---|---|---|
| Python | 3.11.2（`/usr/bin/python3`） | `python` 命令不存在，需显式使用 `python3` |
| pip / pip3 | 均不存在 | `python3 -m pip` 无 pip 模块，`ensurepip` 也不存在（仅验证工具在运行时缺失，不影响后续开发） |
| uv | 未安装 | — |
| Docker | 29.9.2（server 29.9.2-2） | 可用，storage driver `overlayfs`，cgroup v1，**rootless** 模式 |
| Docker Compose | v5.6.1 | 可用 |
| Gitleaks | 未安装 | 需在镜像内安装 |
| Git | 2.39.5 | 无 git-lfs；无需 lfs |
| unzip | 6.00 | 可用 |
| 资源 | 8 vCPU / 16 GiB / 512 GiB 可用 | 单实例完全够用 |

Python 标准库自检：`venv`、`sqlite3`、`ssl` 均可用；sqlite 3.40.1；文件系统编码 UTF-8。

### 1.3 关键环境结论

1. **宿主环境无法直接跑 Python 项目**：无 pip、无 uv、无 fastapi/pydantic/sqlalchemy/pytest。所有 Python 依赖安装与测试必须在容器内完成。这是本环境对工程组织的唯一硬约束，BE-01 需提供容器内闭环的开发命令，不能假设 `pip install -r` 在宿主可执行。
2. 宿主 Python 3.11.2 仅可用于运行只读小脚本（本报告中的 JSON 解析即如此），不可作为运行基线。
3. Docker rootless + cgroup v1：不影响本项目（无特权容器、无固定 IP、无 systemd 需求），但 Compose 内不需要也不应配置 `privileged`、`network_mode: host`、静态 IP。
4. 网络连通性（实测）：`api.github.com` HTTP 200（0.47 s）、`pypi.org` HTTP 200（0.35 s）、`astral.sh` 可达（301）、Docker Registry 可达（`python:3.12-slim`、`python:3.11-slim` manifest 均可解析）。
5. 无 `HTTP_PROXY` 等代理变量，无需为 httpx 配置代理。

### 1.4 已验证的外部服务行为（小样本，非压力测试）

用 `octocat/Hello-World` 做最小验证：

| 验证项 | 结果 |
|---|---|
| `GET /repos/{owner}/{repo}` | 200，返回 `default_branch=master`、`size=1`、`private=false` |
| `GET /repos/{owner}/{repo}/commits/{ref}` | 200，返回 `sha=7fd1a60...`、`commit.committer.date`、`commit.message` |
| 匿名限流 | `x-ratelimit-limit: 60`（每小时），`search` 为 10/分钟；响应头含 `x-ratelimit-remaining`、`x-ratelimit-reset` |
| `codeload.github.com/{o}/{r}/zip/{sha}` | 200，`content-type: application/zip`，体积 487 B |
| 归档结构 | 单一顶层目录 `Hello-World-{sha}/`，目录条目以 `/` 结尾 |
| 非法 SHA | 404，`content-type: text/plain`（**不是 zip**），必须按 content-type + magic 双重校验 |
| Gitleaks 发布产物 | 最新 `v8.30.1`，含 `gitleaks_8.30.1_linux_x64.tar.gz`（约 8.2 MB）与 `checksums.txt` |

未执行、未验证（本阶段不允许）：容器构建与启动、依赖安装、gitleaks 实际运行、SSE 实际推送、任何 Python 库的运行时行为。报告中凡涉及这些的结论均标注为"建议/待验证"。

---

## 2. 技术选型建议

原则：成熟、少依赖、无额外中间件；能在单个 `python:3.x-slim` 容器内自洽运行。

### 2.1 运行时与依赖管理

| 项 | 建议 | 理由 |
|---|---|---|
| Python | **3.12**，镜像 `python:3.12-slim`（tag 已验证可解析） | 冻结栈中所有库当前版本均要求 `>=3.10/3.11`；3.12 生命周期更长，slim 体积小 |
| 依赖管理 | **`requirements.txt` + `requirements-dev.txt`（带上下界约束），Dockerfile 内 `pip install`** | 宿主无 pip/uv，零额外工具链最稳；`pyproject.toml` 仅放项目元数据与 ruff/pytest 配置 |
| uv | 可选加速，非必需 | 当前环境未安装、未验证；若引入，建议以 `COPY --from=ghcr.io/astral-sh/uv:<pin>` 的多阶段方式引入，禁止依赖宿主安装 |
| 并发/运行时 | 单 uvicorn worker（`--workers 1`） | 任务队列为进程内实现，多 worker 会导致状态分裂；扩容属于后续议题 |

版本约束（下界取稳定老版本，上界避开大版本跃迁；括号内为 2026-11-26 PyPI 观测最新值，**未安装验证**）：

```text
fastapi>=0.115,<0.170          # 观测 0.165.0
uvicorn[standard]>=0.30,<0.55  # 观测 0.54.0
pydantic>=2.9,<3               # 观测 2.14.4
pydantic-settings>=2.4,<3      # 观测 2.16.3
sqlalchemy>=2.0.30,<2.2        # 观测 2.1.9
httpx>=0.27,<0.29              # 观测 0.28.1
# dev
pytest>=8.2,<10                # 观测 9.2.0
pytest-asyncio>=0.23,<2        # 观测 1.5.0
respx>=0.21,<0.24              # 观测 0.23.1
ruff>=0.6                      # 观测 0.17.6
```

不引入：Celery/Redis/RabbitMQ、alembic（MVP 用 `Base.metadata.create_all` + `schema_version` 表）、ORM 迁移框架、任何 async SQLite 之外的驱动。

### 2.2 数据库访问

- 使用 **SQLAlchemy 2.0 同步 `Session`**，`create_engine("sqlite:///data/repolens.db")`。
- 连接参数：`connect_args={"check_same_thread": False, "timeout": 30}`；每个连接 `PRAGMA journal_mode=WAL; synchronous=NORMAL; busy_timeout=5000; foreign_keys=ON`（用 `event.listens_for(Engine, "connect")` 统一设置）。
- 异步边界：FastAPI 的 async 端点中通过 `anyio.to_thread.run_sync` / `asyncio.to_thread` 调用仓储；或把 DB 相关端点写成 `def`（FastAPI 自动放入线程池）。**推荐后者**，最少样板。
- 写入串行化：单实例内用一把 `asyncio.Lock` 包裹"写事务"入口，避免 `SQLITE_BUSY`；读操作不加锁。
- 不选 aiosqlite：SQLite 写入本就串行，异步驱动只增加心智负担，无吞吐收益。

### 2.3 Docker

- 单服务 `api`，多阶段构建：`builder` 装 gitleaks 二进制，`runtime` 为 `python:3.12-slim`（非 root 用户 `app`）。
- gitleaks 安装：从 GitHub Release 下载 `gitleaks_8.30.1_linux_x64.tar.gz`，用 `checksums.txt` 校验 sha256 后放入 `/usr/local/bin/gitleaks`（`ARG GITLEAKS_VERSION=8.30.1` 便于升级）。
- slim 镜像无 `curl`/`wget`，healthcheck 用 `python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz').status==200 else 1)"`。
- Compose：仅 `api` + 命名卷（`/app/data` 存 SQLite）+ `tmpfs` 或卷（`/app/work` 存解压临时目录）。不配置 host 网络、不配置特权。
- 容器时区/locale 固定 `TZ=UTC`、`LANG=C.UTF-8`，避免中文路径与日期歧义。

### 2.4 HTTP 客户端

- `httpx.AsyncClient`（单例，`lifespan` 创建/关闭），`follow_redirects=True`（codeload 可能重定向，本阶段未细验），超时 `connect=10s, read=30s, write=30s, pool=5s`。
- 测试用 `respx` 拦截，全测试链路禁止真实外网。
- 可配置 `GITHUB_TOKEN`（可选，仅提升限流额度，产品语义仍是"公开仓库"）：有 token 时 5000/h，无 token 60/h。

### 2.5 后台任务执行器

- 进程内：`asyncio.Queue`（有界，`maxsize=100`）+ 固定 `N=2` 个 worker 协程（`lifespan` 启动），`N` 由 `SCAN_CONCURRENCY` 配置。
- CPU/IO 隔离：GitHub 抓取为 `async`（HTTP），扫描为**同步纯函数**，通过专用 `ThreadPoolExecutor(max_workers=2)` 执行；避免阻塞事件循环，也避免占满默认线程池拖慢 DB 调用。
- 超时：每个任务外层 `asyncio.timeout(SCAN_TIMEOUT_SECONDS=180)`；子进程（gitleaks）单独 `subprocess.run(timeout=60)`，超时 `kill` 进程组。
- 状态持久化：任务状态与阶段进度在每阶段边界写库；启动时扫描 `PENDING/RUNNING` 的遗留任务，统一置为 `INTERRUPTED`（非 `FAILED`），并通过 `GET /scans/{id}` 暴露，前端可重试。不做持久化队列恢复（无 Celery 前提下的正确取舍）。

### 2.6 SSE

- `StreamingResponse(generator, media_type="text/event-stream")`，响应头 `Cache-Control: no-cache`、`Connection: keep-alive`、`X-Accel-Buffering: no`。
- 事件格式：`id: <seq>`、`event: <type>`、`data: <json>`；每 15 s 发送注释行 `: ping` 保活；任务结束后发送 `event: done` 并关闭。
- 扇出：进程内 `EventBus`（`dict[task_id, set[asyncio.Queue]]`），队列 `maxsize=200`，满则丢弃最旧并补一条 `event: lag`（禁止阻塞扫描流程）。
- 关键坑：`GZipMiddleware` 会让 SSE 缓冲失效，必须对 `/events` 路径排除或不用该中间件；流式期间不得持有 DB Session。

### 2.7 静态分析依赖

- 主分析全部 Python 标准库（`zipfile`、`re`、`pathlib`、`hashlib`、`json`、`tomllib`），零三方依赖。
- Gitleaks 以**子进程**方式调用，不引入 Python 绑定：
  `gitleaks dir <workdir> --no-banner --report-format json --report-path <out.json> --exit-code 0 --config /app/rules/gitleaks.toml`
  （`dir` 子命令与参数名基于 v8.19+ 文档，**未在本环境实际运行验证**，BE-04 落地时需一次冒烟确认。）

### 2.8 Pytest 组织

```text
tests/
  unit/            # 纯 domain/扫描/评分，无 IO
  integration/     # FastAPI TestClient + 临时 sqlite 文件
  fixtures/        # 目录样本仓库、录制的 GitHub JSON、LLM 响应
  factories/       # make_file_entry / make_inventory / make_context 等 builder
  conftest.py      # 由 BE-01 独占
```

- 标记：`@pytest.mark.unit`、`@pytest.mark.integration`、`@pytest.mark.slow`；默认 `pytest -m "not slow"`。
- 每个测试用独立 tmp_path 下的 sqlite 文件，禁止共享 `repolens.db`。
- 网络与子进程全部可替换（`respx` / `monkeypatch` 注入 fake gitleaks）。

---

## 3. 核心模块实现建议

### 3.1 仓库接入（BE-02）

**流程（严格顺序，禁止跳步）**

1. URL 规范化：只接受 `https://github.com/{owner}/{repo}`（可容忍结尾 `/`、`.git`、`?tab=` 查询串与 `www.`），拒绝其它 host、带端口、带认证信息、含 `#`；`owner/repo` 校验 `^[A-Za-z0-9_.-]{1,100}$` 且不以 `.` 开头、不含 `..`。
2. `GET /repos/{owner}/{repo}` → `RepositoryMetadata`；`private=true` 或 `archived` 按业务需要记录（archived 不阻断）。
3. `GET /repos/{owner}/{repo}/commits/{default_branch}` → `CommitInfo(sha, committed_at, message_head)`。**只解析一次默认分支，后续全部以 SHA 为锚**，防止"默认分支在扫描期间被 push"导致的快照漂移。
4. `GET https://codeload.github.com/{owner}/{repo}/zip/{sha}` → 流式下载到临时文件。
5. 校验后解压、建索引、清理临时目录（`tempfile.mkdtemp` + `try/finally`、`shutil.rmtree(ignore_errors=True)`；启动时清理 `/app/work` 下超 1 h 的残留目录）。

**关键注意事项**

- **限流**：匿名 60 次/小时（实测）。单次扫描 API 调用数应 ≤ 3。实现一个进程内令牌桶 + 读 `x-ratelimit-remaining`；`403/429` 且带 `Retry-After` 时映射 `RATE_LIMITED`，错误体携带 `retry_after_seconds`。禁止自动重试超过 1 次。
- **下载校验**：先看 `content-type` 是否含 `zip`，再校验前 4 字节 magic `PK\x03\x04`；`404 text/plain` 是"非法 SHA/仓库不存在"的真实形态（已实测）。
- **大小与解压炸弹**：压缩包 ≤ `MAX_ARCHIVE_BYTES`（建议 50 MB，超过则 `REPO_TOO_LARGE`，不产生总分）；条目数 ≤ 20000；单条目解压后 ≤ 5 MB；总解压 ≤ 200 MB；压缩比 > 100 的条目拒绝。用 `ZipInfo.file_size` 先判断再读，禁止 `extractall`。
- **路径安全**：剥离唯一顶层目录（用第一条目或全部条目公共前缀判断，实测格式为 `{repo}-{sha}/`）；拒绝绝对路径、盘符、`..`、反斜杠路径、符号链接条目（`external_attr` 高 16 位含 `S_IFLNK`）；跳过 `__MACOSX/`、`.git/`、`.github/` 不跳过（含 CI 配置，有价值）。
- **文件名编码**：zip 无 UTF-8 flag 时按 `cp437 → utf-8` 兜底，失败则跳过并计入 `coverage.decode_failures`。
- **重要事实**：Commit ZIP 只包含**已提交**文件，`.env`、`.gitignore` 排除项、`node_modules` 不在包内。因此"敏感信息扫描"的语义必须限定为"已提交文件中出现的密钥"，报告措辞与覆盖率说明需一致，不得宣称扫描了工作区。

### 3.2 静态分析（BE-02 索引 / BE-03 / BE-04）

**文件索引（BE-02 产出，成为唯一入口）**

- `FileEntry`：`path`（POSIX 相对路径，已剥离根前缀）、`size`、`ext`、`is_text`、`line_count`（可空，按需懒计算）、`content_hash`（可选，MVP 不计算以省 IO）。
- 文本判定：扩展名白名单优先 → 否则嗅探前 8192 字节是否含 `\x00` 且可 UTF-8 解码率 > 0.9。二进制直接排除，不进入任何 Scanner。
- 排除表集中在一处常量：`node_modules, vendor, dist, build, .venv, venv, __pycache__, .git, target, bin, obj, *.min.js, *.lock, *.map, *.png/jpg/pdf/zip/...`。
- 读取上限：单文件 1 MB（超出则截断并在 `FileEntry.truncated=True`）、单行 2000 字符、总读取 ≤ 200 MB。
- **契约要求**：Scanner 一律接收 `FileInventory` + `FileReader`（按 path 读文本的接口），**不得直接碰 zip 或文件系统**。这样 BE-03/BE-04 可用纯内存 fixture 独立开发，也便于后续换镜像源。

**技术栈识别（BE-03）**

- 标记表驱动：`pyproject.toml|requirements*.txt|setup.py|Pipfile → Python`、`package.json → Node`、`go.mod → Go`、`pom.xml|build.gradle* → Java/Kotlin`、`Cargo.toml → Rust`、`composer.json → PHP`、`Gemfile → Ruby`、`*.csproj|*.sln → .NET`、`Dockerfile|docker-compose.yml → Container`。
- 子项目识别：目录深度 ≤ 2 内出现标记文件的目录视为子项目根；≥ 2 个异种子项目 → `is_monorepo=True`。根目录无标记但子目录有 → 子项目列表非空，根项目缺失。
- 边界：区分"依赖清单存在"与"依赖清单有效"（后者需解析成功，解析失败记 `UNPARSABLE_MANIFEST`，不扣分，只计入覆盖率告警）。

**四类 Scanner 职责划分**

| Scanner | 归属 | 输入 | 典型规则 |
|---|---|---|---|
| 工程完整度 | BE-03 | `FileInventory`, `Technology`, `DetectedProject` | 缺 README、缺依赖清单、缺启动入口 |
| 跨平台兼容性 | BE-03 | `FileInventory`, `DetectedProject` | `.bat/.cmd/.ps1/.vbs`、Windows 专属依赖、`\` 硬编码路径、`.sln` |
| 环境可移植性 | BE-04 | `FileInventory` 文本 | 绝对路径 `/Users/*`、`/home/*`、`C:\*`、`/mnt/c/*` |
| 敏感信息安全 | BE-04 | `FileInventory` 文本 + gitleaks 输出 | 私钥、云厂商 key、`.env`、`token=` 赋値、自定义正则 |

**启动入口判定（工程完整度）**

- 正命中：`main.py`/`app.py`/`__main__.py`/`manage.py`、`package.json` 的 `scripts.start|dev`、`Dockerfile` 的 `CMD|ENTRYPOINT`、`Procfile`、`docker-compose.yml`。
- 反例：仅有 `*.py` 工具脚本、仅有库的 `__init__.py` → 不视为入口。库型项目（无入口）应判 `NOT_APPLICABLE` 而非扣分（与 3.3 "不适用规则"契约联动）。

**常见误报与上下文判断**

- 文档/示例里的危险内容：`docs/`、`examples/`、`*.md` 代码块中的密钥与绝对路径 → 降一档置信度（MEDIUM），或按配置排除；**不可直接按 CRITICAL 计**。
- 测试夹具：`tests/fixtures/` 下的假密钥、假路径 → 单独规则 `SEC-TEST-FIXTURE`，LOW/INFO，并降低置信度。
- 依赖锁文件、生成代码、minified 文件 → 排除。
- `.ps1`/`.bat` 存在于 `scripts/` 且 README 声明跨平台 → 仅 LOW；若仓库同时有 `.sh` 等价脚本，则视为"跨平台发布"而非"仅 Windows"。
- 正则陷阱：`C:\` 会与字符类区间、URL `scheme://`、正则字面量冲突；必须要求后续字符为 `[A-Za-z0-9_\-]` 且不在 `http(s)://` 上下文中。`/home/` 需排除 `/home/user` 出现在 URL path、Dockerfile 的 `WORKDIR /home/app`（可接受）。
- Windows 专属依赖需按生态列举（Python `pywin32/winreg/msvcrt/winsound/wmi`，Node `fsevents/node-windows/windows-registry`，.NET `*.csproj` 的 `net*-windows` TFM），不做"包含 win 字样"的粗暴匹配。

**Gitleaks 与自定义规则合并**

- 两条通道独立产出 `Finding`，随后由**确定性合并器**（归属 BE-04，纯函数）归一：
  1. 路径统一 POSIX 相对路径；
  2. 同 `path` 且行号差 ≤ 2 且 `secret_hash` 相同，或 `secret_hash` 相同且同 `path` → 视为同一风险，合并 `sources: ["gitleaks","custom:SEC-XXX"]`，`rule_id` 取优先级更高者（gitleaks 熵/模式判定精度更高）；
  3. 规则族相同但值不同 → 保留独立 finding（属于同规则多次命中，受累计扣分上限约束）。
- 冲突不得"取其一丢弃来源"：`sources` 数组是后续可解释性的唯一依据。

**脱敏**

- 三层：构造 `Evidence` 时即脱敏（不存原文）；日志/异常消息二次过滤（全局 `logging.Filter` 正则擦除疑似密钥）；API 序列化前不额外处理（因为模型里本就没有明文）。
- 保留信息：`secret_hash = HMAC-SHA256(EVIDENCE_HMAC_KEY, raw_value)` 前 16 hex，用于去重与指纹，不可逆。默认 key 来自配置，dev 允许固定默认值并在启动日志中警告。
- 代码片段：仅保留命中行前后 ±0 行、值替换为 `<REDACTED:sha8>`，最大 200 字符；`.env` 类只保留 `KEY=<REDACTED>` 形式。
- gitleaks 调用**不加** `--redact`（需要原值算 hash），但输出文件落在临时目录、解析后立即删除，且禁止把原始 JSON 写入日志或数据库。

### 3.3 评分引擎（BE-05）

**风险归并**

- 指纹（跨次运行稳定）：
  `fingerprint = sha256(f"{category}|{rule_id}|{path}|{evidence_hash_or_normalized_snippet}")[:32]`
  明确**不含行号**、不含严重级、不含发现顺序。`evidence_hash` 对密钥类用 value HMAC，对路径/结构类用规范化片段（去空白、去绝对前缀后）哈希。
- `Finding` 不可变，`id` 由指纹派生（可读性前缀 `fnd_`），同一报告内唯一。

**扣分计算（确定性，唯一实现入口）**

```text
base   = {CRITICAL:40, HIGH:20, MEDIUM:8, LOW:3, INFO:0}
coef   = {HIGH:1.0, MEDIUM:0.5, LOW:0.0}
d_i    = base[risk] * coef[confidence]        # 单次有效扣分，float，保留 2 位
per_rule_total = min(sum(d_i for i in rule), 2 * max(d_i for i in rule))
category_score = max(0, 100 - sum(per_rule_total over rules in category))
total          = round(sum(w_c * category_score_c))   # w = 0.30/0.20/0.20/0.30
```

- 上限计算必须**顺序无关**：先算 `max(d_i)` 再与 `Σ d_i` 比较，不可边遍历边截断（否则结果依赖扫描顺序，破坏可复现性）。
- `INFO` 与 `coef=0` 的 finding 参与展示与 `RuleResult` 记录，但不产生扣分；`DeductionDetail` 中仍保留条目，`effective=0`。
- 浮点：全程 `Decimal` 或先转"分"（×100 整数）再累加，最终 `round` 一次；禁止在中间步骤四舍五入。
- 结果包含逐条 `DeductionDetail(rule_id, finding_ids, raw_sum, capped_at, applied, capped: bool)`，便于审计与前端解释。

**不适用规则**

- 触发条件：类别在本次仓库上下文中无意义（如库项目无启动入口、无任何 Windows 相关面）。输出 `applicable=False`，**该类别不产生扣分**，同时权重处理见 §7 D1（需决策）。
- 禁止用"不适用"掩盖扫描失败：扫描失败/未执行 → `coverage.complete=False`，而不是 `applicable=False`。二者语义必须在枚举上分开。

**部分扫描与安全熔断**

- `coverage.complete=False`（超时、Gitleaks 不可用、文件被跳过比例超阈值、解压截断）→ **不产生总分**，`score=None`、`score_status=PARTIAL`，仅返回 finding 与覆盖率。
- 熔断：任一类目扫描引擎异常 → 该类别标记 `engine_status=FAILED`，整体不得输出正式总分（宁可无分，不可错分）。
- 高置信 CRITICAL 安全风险：仅当 `category=SECURITY ∧ risk=CRITICAL ∧ confidence=HIGH` 时 `total = min(total, 59)`；封顶在明细中显式记录 `critical_cap_applied=true`。
- 总分与等级映射当前未定义（冻结基线只定义 finding 风险等级），见 §7 D2，暂由 `score` 原值 + `critical_cap_applied` 呈现。

### 3.4 持久化（BE-06）

**表结构要点**

| 表 | 关键字段 | 约束 |
|---|---|---|
| `repositories` | `id`, `host`, `owner`, `name`, `full_name`, `default_branch`, `created_at` | `UNIQUE(host, owner, name)` |
| `scan_tasks` | `id`, `repository_id`, `commit_sha`, `status`, `progress`, `stage`, `error_code`, `created_at`, `started_at`, `finished_at` | 索引 `(status)`, `(repository_id, created_at)` |
| `reports` | `id`, `task_id`, `repository_id`, `commit_sha`, `ruleset_version`, `scoring_version`, `status`, `score`, `coverage_complete`, `created_at` | `UNIQUE(repository_id, commit_sha, ruleset_version, scoring_version)` |
| `findings` | `id`, `report_id`, `fingerprint`, `category`, `rule_id`, `risk`, `confidence`, `path`, `line`, `sources`, `evidence_json`, `effective_deduction` | `UNIQUE(report_id, fingerprint)` |
| `scores` | `report_id`(PK), `total`, `category_scores_json`, `deductions_json`, `critical_cap_applied`, `coverage_json` | 1:1 报告 |
| `ai_advices` | `id`, `report_id`, `mode`, `status`, `provider`, `model`, `prompt_version`, `payload_json`, `error_code`, `created_at` | `UNIQUE(report_id, mode, prompt_version)` |

- JSON 列用 `sqlalchemy.JSON`，内部结构由 Pydantic 序列化，读回时重新校验（防止历史数据污染业务）。
- 删除级联：`report` 删除 → `findings/scores/ai_advices` 级联（`ondelete="CASCADE"` + `PRAGMA foreign_keys=ON`）；`repository` 不随报告删除。
- 事务边界：**一个阶段一个事务**，不要在 HTTP 请求期间长期持有写锁。报告写入采用"先写 header（status=BUILDING）→ 批量写 findings → 更新为 READY"的两段式，失败可留可诊断的半成品（`BUILDING`/`FAILED` 不参与缓存命中）。

**缓存与复用**

- 命中键：`(repository_id, commit_sha, ruleset_version, scoring_version)` 且 `status=READY` 且 `coverage_complete=true`。
- 部分报告**不参与复用**，但可作为诊断返回（带 `PARTIAL` 标记，需显式开关）。
- 复用命中时不新建 `ScanTask` 的扫描流程，直接返回既有 `report_id` 并令任务 `status=REUSED`（或立即 `SUCCEEDED` + `cached=true`）；需在 API 响应中明确标识，避免用户误以为重新扫描。
- TTL 不做（同 Commit 内容不变），仅当 `ruleset_version` 变化时自然失效。

**SQLite 并发**

- WAL + `busy_timeout=5000`，写操作串行化（见 2.2）。
- 单实例 2 并发扫描 + 若干读请求在 WAL 下无压力；不使用 `IMMEDIATE` 事务的读，避免读阻塞。
- 备份/体积：单报告 findings 通常 < 500 条，一个月量级仍 < 1 GB，无需分区。

### 3.5 任务编排（BE-07）

- 状态机：`PENDING → RUNNING → (SUCCEEDED | PARTIAL | FAILED | INTERRUPTED | CANCELLED)`。`PARTIAL` 表示"扫描完成但覆盖不完整"，与 `FAILED`（异常终止）严格区分。
- 阶段：`FETCH_METADATA(5) → RESOLVE_COMMIT(15) → DOWNLOAD(30) → INDEX(45) → TECH(60) → SCAN(75) → SCORE(90) → PERSIST(100)`，进度为单调递增整数，SSE 与 `GET /scans/{id}` 共用同一份 `progress` 字段（单一事实源）。
- 并发控制：`asyncio.Semaphore(SCAN_CONCURRENCY=2)` + `ThreadPoolExecutor(2)`；超出队列容量返回 `429 SCAN_QUEUE_FULL`（业务错误码，非 500）。
- 超时与资源释放：`asyncio.timeout(180)` 包裹整个任务；`finally` 中必做：关闭临时目录、kill 遗留 gitleaks 子进程、释放 executor future、清理 SSE 订阅、写终态。异常路径同样要写终态，避免任务永久 `RUNNING`。
- 取消：`POST /scans/{id}/cancel` 仅对 `PENDING/RUNNING` 生效，置 `CANCELLED` 并触发事件；正在进行的工作通过 `asyncio.CancelledError` 传播（子进程需显式 kill）。
- 重启：`lifespan` 启动时把遗留 `PENDING/RUNNING` 置 `INTERRUPTED`，事件补发 `done`。不重建队列任务。
- SSE：订阅前先查库判断任务是否已终态，终态则立即回放终态事件并结束（避免"页面刷新后永远等不到 done"）。

### 3.6 API 层（BE-07）

建议路由（`/api/v1`，除健康检查外统一前缀）：

| 方法 | 路径 | 用途 |
|---|---|---|
| POST | `/scans` | 提交仓库 URL，202 返回 `task_id`（或 `cached=true` + `report_id`） |
| GET | `/scans/{task_id}` | 任务状态、阶段、进度、错误码 |
| GET | `/scans/{task_id}/events` | SSE 进度流 |
| POST | `/scans/{task_id}/cancel` | 取消 |
| GET | `/reports/{report_id}` | 完整报告（元数据 + 评分 + findings + AI 建议） |
| GET | `/reports` | 按 `repo_url` / `commit_sha` 查询历史 |
| GET | `/reports/{report_id}/export` | `format=json|markdown` |
| GET | `/meta/rules` | 规则集与版本（前端展示与可解释性） |
| GET | `/healthz`, `/readyz` | 存活/就绪（readyz 检查 DB 可写 + gitleaks 存在） |

- 统一响应封装：成功为资源本身，错误统一 `{"error": {"code": "...", "message": "...", "details": {...}}}`，HTTP 码由错误码映射（`REPO_NOT_FOUND→404`、`RATE_LIMITED→429`、`REPO_TOO_LARGE→413`、`SCAN_TIMEOUT→504`、`QUEUE_FULL→429`）。
- `POST /scans` 幂等：同 URL + 同 SHA 且有完整报告 → 直接返回 `cached`，不再排队（受 §7 D6 约束）。
- CORS：dev 允许 `*`，生产读配置；本阶段无前端 origin 约束。
- 分页：`GET /reports` 必须分页（`limit≤50, offset`），findings 在报告详情内按 `category` 分组返回，不分页（单报告量可控），超 200 条时提供 `?include_findings=false`。

### 3.7 AI Mock（BE-08）

**抽象**

```text
LLMProvider (Protocol, async)
  async generate(request: LLMRequest) -> LLMResponse
LLMRequest: prompt_version, system, user_payload(已脱敏), response_schema_id, max_tokens, temperature, metadata
LLMResponse: raw_text, parsed: dict|None, provider, model, usage, latency_ms, finish_reason
```

- 业务层不感知 Provider 差异：`AIAdvisorService` 只做"构造脱敏输入 → 调 Provider → 校验 schema → 落库"。
- `mode ∈ {disabled, mock, real}` 由 `AI_MODE` 配置；`disabled` 时直接返回 `AIAdvice(status=DISABLED)`，不落外部调用；默认 `mock`。

**Mock 实现**

- 确定性：响应由 `sha256(prompt_version|payload)` 选择 fixture，同一输入永远同一输出（便于快照测试）。
- 场景注入：`AI_MOCK_SCENARIO=ok|malformed_json|schema_violation|timeout|rate_limit|server_error|empty`（全局），或请求头 `X-Mock-Scenario` 覆盖（仅 dev）。所有异常路径都必须被业务层捕获并落 `AIAdvice(status=FAILED, error_code=...)`，**绝不影响报告主体可用性**。
- Fixture 覆盖：完整建议、空 findings、仅安全风险、CRITICAL 封顶、不可解析 JSON、schema 缺字段、超长文本（截断）、超时。
- 延迟模拟：`AI_MOCK_DELAY_MS`，用于验证 SSE 与前端 loading。

**Mock/Real 隔离**

- 缓存键：`sha256(mode|provider|model|prompt_version|input_hash)`，`mode` 必须参与键，防止 real 结果被 mock 命中（反之亦然）。
- `ai_advices` 表按 `(report_id, mode, prompt_version)` 唯一，切换模式不覆盖旧记录。
- 真实 Provider 接入边界（BE-11）：只需新增 `OpenAICompatProvider`/`AnthropicProvider` 实现 `LLMProvider`，注册到工厂；业务层、DB、API 均不改动。要求：`response_format=json_schema` 等能力差异由 Provider 内部处理，统一抛出 `AI_PROVIDER_ERROR` / `AI_RESPONSE_INVALID`。

**输入脱敏（AI 侧，独立于 Finding 脱敏）**

- 只发 `path` + `rule_id` + `risk` + 摘要片段（≤200 字符，已擦除密钥）；不发完整文件、不发原始密钥、不发仓库克隆地址的私有信息。
- 明确禁止发送：任何 `evidence_hash` 原像、`.env` 内容、用户输入 URL 的 query 参数。

---

## 4. 公共契约缺口

优先级定义：**BLOCKER** = 未定义则 BE-02…BE-08 无法并行开工；**REQUIRED** = BE-01 必须补齐，否则开发中必然返工；**RECOMMENDED** = 可延后。

| ID | 缺口 | 优先级 | 影响模块 | 建议 |
|---|---|---|---|---|
| GAP-001 | 四类分析类别的机器可读枚举与权重常量未定义（中文名无法作为 key） | BLOCKER | BE-03/04/05/06/07 | 定义 `AnalysisCategory(str, Enum)`: `COMPLETENESS / CROSS_PLATFORM / ENV_PORTABILITY / SECURITY`，并附 `CATEGORY_WEIGHTS` 常量（0.3/0.2/0.2/0.3），全项目只引用枚举 |
| GAP-002 | Scanner 输入输出契约未定：谁生产 Finding、RuleResult 与 Finding 的关系、是否允许 Scanner 直接写库 | BLOCKER | BE-03/04/05/07 | 冻结 `Scanner.scan(ctx: ScanContext) -> ScannerResult`（同步纯函数）；Scanner 只产 `RuleResult` + `Finding` + `CoverageContribution`，不写库、不读文件系统；聚合由 pipeline 完成 |
| GAP-003 | 同步/异步边界未约定，各模块可能写出互不兼容的签名 | BLOCKER | 全部 | 冻结：`RepositoryProvider` / `LLMProvider` / 仓储为 `async`（或同步+线程池包装二选一，需统一）；`Scanner.scan` 与评分函数为**同步阻塞**，由编排层放入线程池 |
| GAP-004 | `FileInventory` / `FileEntry` 字段与路径规范未定（根前缀剥离、POSIX 归一、文本判定、截断标记） | BLOCKER | BE-02/03/04 | 冻结字段集与"path 为已剥离根前缀的 POSIX 相对路径"这一不变量，并提供 `FileReader.read_text(path) -> str` 抽象，Scanner 不得触碰 zip |
| GAP-005 | 风险等级/置信度/扣分常量与 `effective_deduction` 唯一计算入口未固化 | BLOCKER | BE-03/04/05 | 常量与唯一 helper 放 BE-01 的 `domain/scoring/constants.py` + `compute_deduction()`，禁止各 Scanner 自算扣分 |
| GAP-006 | 风险指纹公式与跨引擎去重契约未定 | BLOCKER | BE-04/05/06 | 冻结 `fingerprint=sha256(category|rule_id|path|evidence_hash)[:32]`（不含行号、不含顺序）；定义合并窗口（同行路径 ±2 行）与 `sources: list[str]` 字段 |
| GAP-007 | 报告缓存键与"可复用"判定条件未定 | BLOCKER | BE-06/07 | 冻结唯一键 `(repository_id, commit_sha, ruleset_version, scoring_version)` 且 `coverage_complete=true`、`status=READY` 才可复用；部分报告不复用 |
| GAP-008 | 统一异常层级与错误码枚举未定义，各层将各自抛裸异常 | BLOCKER | 全部 | `AppError(code: ErrorCode, message, details)` 为唯一基类；`ErrorCode` 枚举 + `HTTP 码映射表` 由 BE-01 提供，API 层唯一 `exception_handler` |
| GAP-009 | "不适用类别"的权重处理未定义，直接决定总分口径 | REQUIRED | BE-05/07/08 | 建议：不适用类别 `applicable=false`，剩余类别权重按比例归一；所有历史分数需记录 `weights_applied` 以保可比性（另见 §7 D1） |
| GAP-010 | 扣分精度与舍入规则未定义（浮点累积会导致分数抖动） | REQUIRED | BE-05/06 | 内部用整数"分"（×100）累加，仅最终一次 `round`；`DeductionDetail` 保留 2 位小数展示 |
| GAP-011 | `ScanCoverage` 字段集未定义（文件统计、跳过原因分类、引擎可用性、完整判定阈值） | REQUIRED | BE-02/04/05/07 | 冻结：`total_files/scanned_files/skipped{binary,excluded,too_large,decode_failed}/bytes_read/truncated/engines{gitleaks:OK|UNAVAILABLE}/complete:bool/reasons:list` |
| GAP-012 | ScanTask 状态机与进度事件模型（阶段枚举、SSE event 名与 payload、进度单调性） | REQUIRED | BE-06/07/08 | 冻结 `ScanStatus`、`ScanStage`、`ScanProgressEvent`；进度写入 DB 与 SSE 共用同一模型 |
| GAP-013 | Evidence 脱敏时机与 HMAC key 管理未定义 | REQUIRED | BE-04/06/08 | 冻结"构造即脱敏"，`Evidence` 模型无明文字段；`EVIDENCE_HMAC_KEY` 入配置，dev 默认值启动告警；`evidence_hash` 长度固定 16 hex |
| GAP-014 | Gitleaks 缺失/失败时的降级语义未定（会误报"完整扫描"） | REQUIRED | BE-04/05/07 | 缺失 → `engines.gitleaks=UNAVAILABLE` → `coverage.complete=false` → 无正式总分；只跑自定义规则时必须显式标注"部分覆盖" |
| GAP-015 | `AIAdvice` 结构（章节、状态、mode、prompt_version）与 `LLMProvider` 接口未定 | REQUIRED | BE-08/11 | 冻结 `AIAdviceStatus{PENDING,READY,FAILED,DISABLED}`、`AIAdviceSection` 枚举、`LLMRequest/LLMResponse` 数据类；Provider 只负责"文本进、文本出" |
| GAP-016 | AI 缓存键未含 mode，Mock 结果可能污染 Real | REQUIRED | BE-08/11 | 键必须含 `mode|provider|model|prompt_version|input_hash`；DB 唯一键含 `mode` |
| GAP-017 | 报告与 Finding/Score/AIAdvice 的关联与级联删除规则未定 | REQUIRED | BE-06/07/08 | 冻结 `Report 1:N Finding`、`Report 1:1 Score`、`Report 1:N AIAdvice(mode)`，`ON DELETE CASCADE` + `PRAGMA foreign_keys=ON` |
| GAP-018 | 仓库标识规范化（host/owner/name、大小写、URL 变体）未定，导致重复入库 | REQUIRED | BE-02/06/07 | 统一 `RepositoryKey(host, owner.lower(), name.lower())`；`repositories` 表唯一约束；原始 URL 仅作展示字段 |
| GAP-019 | 扫描资源上限常量未定（文件数、单文件大小、总字节、超时、并发） | REQUIRED | BE-02/04/07 | 集中在 `core/limits.py`：条目 20000/单文件 5 MB/解压 200 MB/压缩包 50 MB/文本读取 1 MB/扫描超时 180 s/并发 2 |
| GAP-020 | SSE 断线重连语义未定（是否支持 `Last-Event-ID` 回放） | RECOMMENDED | BE-07 | MVP 只保证"重连后从 DB 取当前状态 + 后续增量"；完整回放留待后续（见 §7 D5） |
| GAP-021 | `ruleset_version` / `scoring_version` 的生成与固化方式未定，报告不可比 | RECOMMENDED | BE-05/06 | 常量手写版本号（如 `ruleset=1.0.0`、`scoring=1.0.0`），随规则变更递增；报告落库快照 |
| GAP-022 | AI 输出 schema 校验失败后的重试/降级策略未定 | RECOMMENDED | BE-08/11 | 最多 1 次重试（仅对可解析失败），仍失败则 `AIAdvice(FAILED, AI_RESPONSE_INVALID)`；不影响报告主体 |
| GAP-023 | 导出格式的数据模型未定（Markdown 模板、JSON 版本） | RECOMMENDED | BE-08 | 导出复用 `Report` 公共模型 + 版本化 `export_version`，Markdown 为纯模板渲染，不含新逻辑 |
| GAP-024 | 结构化日志字段与 trace 关联未定 | RECOMMENDED | 全部 | 统一注入 `task_id`/`report_id`/`stage` 到 log record；JSON 日志格式在 BE-01 定义 |
| GAP-025 | 总分与"体检结论/等级"的映射未定义，报告展示口径不一 | RECOMMENDED | BE-07/08 | 冻结基线只定义 finding 风险等级；总分展示先只给数值 + 封顶标记（见 §7 D2） |

统计：**BLOCKER 8 项**，**REQUIRED 11 项**，**RECOMMENDED 6 项**，共 25 项。

---

## 5. 并行开发准备

### 5.1 依赖关系

```text
BE-01 (契约+骨架)  ──┬─→ BE-02 (接入+索引) ─→ BE-04 (路径/敏感)  ┐
                     ├─→ BE-03 (完整度/平台) ───────────────────┤
                     ├─→ BE-06 (持久化) ────────────────────────┤→ BE-07 (编排+API) → BE-08 (AI+导出) → BE-09 (集成) → BE-10 (审查) → BE-11 (Real AI)
                     └─→ BE-05 (评分，依赖 Finding 契约) ───────┘
```

- BE-03、BE-04 只依赖 `FileInventory` + `Finding` 契约，**不依赖 BE-02 的实现**，可用 fixture 第一天开工。
- BE-05 只依赖 `Finding`/`DeductionDetail` 契约，可用构造的 findings 列表开发，与 BE-02/03/04 完全并行。
- BE-06 只依赖实体契约（Pydantic）与表结构，可用内存 sqlite 独立开发。
- BE-08 只依赖 `Report` 契约与 `LLMProvider` 抽象，可全程 Mock 开发，与任何模块并行。
- BE-07 是唯一强依赖方（需要 pipeline 形态），建议在 BE-01 后先做"骨架版 pipeline"（拼接 stub），再随各模块就绪替换。

### 5.2 公共文件所有权（写入冲突清单）

| 路径 | 所有者 | 规则 |
|---|---|---|
| `app/domain/enums.py`、`errors.py`、`constants.py` | BE-01 | 冻结后只读；变更须经 BE-09 仲裁并全员通知 |
| `app/domain/models/**`（所有公共 Pydantic 模型） | BE-01 | 同上；各 Agent 只读引用 |
| `app/domain/protocols/**`（Provider/Scanner/Repository 接口） | BE-01 | 同上 |
| `app/core/config.py`、`core/logging.py`、`core/limits.py`、`core/redaction.py` | BE-01 定义骨架，BE-04 填充脱敏实现 | 签名不得改动；新增配置项集中追加，避免逐行冲突 |
| `app/api/router.py` | BE-01（单点注册） | 各 Agent 只新增自己的 router 文件，**不修改 router.py**；如需注册由 BE-09 统一加一行 |
| `app/api/deps.py` | BE-01 | 依赖注入唯一入口 |
| `pyproject.toml` / `requirements*.txt` | BE-01 | 依赖按模块分段注释；新增第三方库必须报 BE-09，避免并行写入 |
| `app/db/models.py`、`migrations/` | BE-06 | BE-07/08 需要新表时提需求给 BE-06，不自行建表 |
| `app/services/pipeline.py` | BE-07（骨架），BE-05 只提供纯函数 | **最高冲突点**：pipeline 只做编排，评分逻辑不得内联 |
| `app/infrastructure/github/**`、`archive/**`、`indexer.py` | BE-02 | — |
| `app/scanners/completeness*.py`、`platform*.py`、`technology*.py` | BE-03 | — |
| `app/scanners/paths*.py`、`secrets/**`、`rules/*.toml` | BE-04 | — |
| `app/domain/scoring/**` | BE-05 | — |
| `app/db/**`、`app/repositories/**` | BE-06 | — |
| `app/api/routers/scans.py`、`reports.py`、`app/services/task_queue.py`、`event_bus.py` | BE-07 | — |
| `app/infrastructure/llm/**`、`app/services/ai_advisor.py`、`export/**` | BE-08 | — |
| `tests/conftest.py`、`tests/factories/**`、`tests/fixtures/**` | BE-01 | 其他 Agent 只在自己的 `tests/unit/<module>/` 下新增文件 |
| `Dockerfile`、`docker-compose.yml`、`.env.example`、`Makefile`、`README.md` | BE-01 | — |
| `docs/development/BACKEND_RESEARCH.md` | BE-00 | 只读 |

### 5.3 完全可独立开发的模块

- BE-03（完整度 + 平台检测）：输入全为内存 fixture。
- BE-04（路径 + 敏感）：gitleaks 以 `FakeSecretEngine` 替身注入，可完全离线开发。
- BE-05（评分）：输入为手工构造的 `Finding` 列表，纯函数，可用属性测试（顺序无关性、幂等性）。
- BE-08（AI + 导出）：Mock Provider + Report fixture。

### 5.4 Fixture / Fake / Stub 策略

| 模块 | 替身 | 说明 |
|---|---|---|
| BE-02 | `respx` 路由表 + `tests/fixtures/github/*.json`（录制的最小响应） | 禁止测试内真实联网；另备 1 个 `integration` 标记的联网冒烟（默认 skip） |
| BE-02 | `tests/fixtures/repos/{fullstack-python,windows-only,secrets-heavy,monorepo,library}/` 真实目录 | 由 `build_inventory(dir)` 转 `FileInventory`，BE-03/04 直接用 |
| BE-03/04 | `make_file_entry()` / `make_inventory()` builder | 构造边界用例（超长行、二进制嗅探、cp437 文件名、截断） |
| BE-04 | `FakeSecretEngine`（固定 JSON 输出）+ 真实 gitleaks 的 `slow` 冒烟 | 保证 CI 无二进制也能跑 |
| BE-05 | `make_finding(category, risk, confidence, rule_id, path)` | 覆盖：单规则多次命中封顶、coef=0、类别不适用、CRITICAL 封顶、部分覆盖 |
| BE-06 | `tmp_path` sqlite + `sessionmaker` fixture | 每测试独立库，`create_all` 建表 |
| BE-07 | `StubPipeline`（固定阶段耗时 + 注入异常） | 专测超时、取消、重启遗留、SSE 终态回放 |
| BE-08 | `MockLLMProvider(scenario=...)` | 覆盖 ok/malformed/timeout/schema_violation |
| 全局 | `tests/factories/report.py` 生成完整 `Report` 快照 | BE-07/08 的接口测试基线 |

### 5.5 BE-01 完成后的并行启动条件

BE-01 交付 `v0.1-contract` 后，BE-02…BE-08 应能同时开工，判断标准：

1. `from app.domain.models import *` 可导入且全部有类型注解与 `model_config(frozen=True)`（值对象）。
2. 所有协议（`RepositoryProvider`、`Scanner`、`LLMProvider`、`ReportRepository` 等）可被 `isinstance`/`runtime_checkable` 检查。
3. `pytest` 空跑通过，`tests/conftest.py` 提供 `inventory`、`findings`、`db_session`、`report` 四个通用 fixture。
4. 容器内 `pytest -q` 与 `uvicorn app.main:app` 均可运行（仅健康检查）。
5. `docs/development/CONTRACTS.md`（BE-01 产出）写明每个模型的字段语义与不变量。

---

## 6. BE-01 初始化建议

### 6.1 必须建立的公共模型

| 分组 | 模型 |
|---|---|
| 仓库 | `RepositoryKey`、`RepositoryMetadata`、`CommitInfo` |
| 快照 | `RepositorySnapshot`（`commit`, `archive_bytes`, `root_prefix`, `fetched_at`）、`FileInventory`、`FileEntry` |
| 技术栈 | `Technology`、`DependencyManifest`、`DetectedProject`、`TechnologyProfile` |
| 扫描 | `ScanContext`（`snapshot`, `inventory`, `reader`, `technology`, `limits`, `deadline`）、`RuleResult`、`ScannerResult`、`CoverageContribution` |
| 风险 | `Finding`、`Evidence`、`RiskSummary` |
| 评分 | `ReadinessScore`、`CategoryScore`、`DeductionDetail`、`ScanCoverage` |
| 任务/报告 | `ScanTask`、`ScanProgressEvent`、`Report`、`ReportSummary` |
| AI | `AIAdvice`、`AIAdviceSection`、`AIAdviceStatus`（枚举）、`LLMRequest`、`LLMResponse` |

不变量（必须写进 docstring）：`Evidence` 无明文；`Finding` 不可变且 `fingerprint` 必填；`ReadinessScore.total` 在 `coverage.complete=false` 时为 `None`；`FileEntry.path` 为剥离根前缀的 POSIX 相对路径。

### 6.2 必须统一的枚举

`AnalysisCategory`、`RiskLevel`、`Confidence`、`ScanStatus`、`ScanStage`、`ScanCoverageStatus`、`ScoreStatus{FINAL, PARTIAL, NONE}`、`RuleApplicability{APPLICABLE, NOT_APPLICABLE}`、`EngineStatus{OK, UNAVAILABLE, FAILED}`、`AIMode{DISABLED, MOCK, REAL}`、`AIAdviceStatus`、`ErrorCode`、`FindingSource{GITLEAKS, CUSTOM_RULE, HEURISTIC}`。

### 6.3 必须冻结的接口

- `RepositoryProvider`：`fetch_metadata` / `resolve_commit` / `download_archive`（async）。
- `Scanner`：`name: str`、`category: AnalysisCategory`、`ruleset_version: str`、`scan(ctx) -> ScannerResult`（同步）。
- `LLMProvider`：`mode`、`async generate(LLMRequest) -> LLMResponse`。
- 存储接口：`ReportRepository`、`ScanTaskRepository`（async 或同步，二选一后全局统一）。
- `Redactor`：`redact(value) -> str`、`hash(value) -> str`（BE-04 实现）。
- `Clock`（可注入时间，便于测试确定性）——建议加，代价极低。

### 6.4 配置项（`pydantic-settings`，前缀 `REPOLENS_` 或扁平名）

```text
APP_ENV, DATABASE_URL, WORK_DIR, GITHUB_TOKEN(optional), GITHUB_TIMEOUT_SECONDS,
SCAN_CONCURRENCY=2, SCAN_TIMEOUT_SECONDS=180, SCAN_QUEUE_MAXSIZE=100,
MAX_ARCHIVE_BYTES=52428800, MAX_UNCOMPRESSED_BYTES=209715200, MAX_FILES=20000,
MAX_FILE_BYTES=5242880, MAX_TEXT_BYTES=1048576,
RULESET_VERSION=1.0.0, SCORING_VERSION=1.0.0,
AI_MODE=mock, AI_MOCK_SCENARIO=ok, AI_MOCK_DELAY_MS=0, AI_TIMEOUT_SECONDS=30,
EVIDENCE_HMAC_KEY=<dev default>, LOG_LEVEL=INFO, CORS_ORIGINS
```

### 6.5 工程骨架（仅骨架，不含业务实现）

```text
app/
  main.py                # FastAPI app + lifespan + healthz
  api/                   # router.py、deps.py、routers/(health.py 占位)
  application/           # 用例服务占位
  domain/                # enums/errors/constants/models/protocols/scoring(constants only)
  infrastructure/        # github/ archive/ llm/ db/ 占位 __init__
  core/                  # config/logging/limits/redaction(接口)/clock
tests/                   # conftest + factories + fixtures 目录
docker/                  # Dockerfile、entrypoint
docs/development/        # 本报告 + CONTRACTS.md（BE-01 产出）
requirements.txt / requirements-dev.txt / pyproject.toml / docker-compose.yml / .env.example / Makefile / README.md
```

`Makefile` 必备目标（因宿主无 pip，全部走容器）：`make up`、`make test`（`docker compose run --rm api pytest`）、`make lint`、`make fmt`、`make shell`。

### 6.6 交付验收（BE-09/10 可据此校验）

1. `docker compose build` 成功，镜像含 gitleaks 且 `gitleaks version` 与 `ARG` 一致。
2. `pytest -q` 通过（此时仅有契约自测：枚举完整性、模型不可变性、`compute_deduction` 单元测试）。
3. `GET /healthz` 返回 200；`/readyz` 检查 DB 与 gitleaks。
4. `CONTRACTS.md` 覆盖 §4 全部 BLOCKER 条目，逐条标注"已冻结"。

---

## 7. 待决策事项

| ID | 问题 | 为什么必须由 ChatGPT/用户决定 | 建议默认值 |
|---|---|---|---|
| D1 | 某一类分析"不适用"时，总分是按剩余类别权重归一，还是保留固定权重按 100 分制扣减？ | 直接改变所有分数的数值与历史可比性，属评分语义，非实现细节 | 归一化（更符合"不适用不惩罚"直觉），并在报告记录 `weights_applied` |
| D2 | 总分是否需要映射为体检等级/结论文案（如"良好/需整改"）？阈值多少？ | 冻结基线只定义 finding 风险等级，未定义总分分档；涉及产品口径 | 暂只展示数值 + CRITICAL 封顶标记，不引入等级 |
| D3 | 是否启用可选 `GITHUB_TOKEN`（匿名 60 次/小时，实测）以提升限流额度？ | 涉及部署密钥与合规口径 | 支持可选配置，缺省不启用 |
| D4 | 同 Commit 报告复用的边界：永久复用，还是需要"强制重扫"开关？ | 影响 API 契约与缓存语义 | 默认复用 + `POST /scans?force=true` 强制重扫 |
| D5 | SSE 是否需要持久化进度日志以支持 `Last-Event-ID` 完整回放？ | 增加一张表与写入频率，需权衡 | MVP 不回放（重连读 DB 状态），后续再评估 |
| D6 | 真实 AI Provider 的厂商与模型是否已定（BE-11 前置）？ | 影响 `LLMProvider` 能力假设（JSON schema、token 上限） | 保持 Provider 无关，BE-08 只冻结抽象 |

其余事项（规则清单细节、正则集合、Markdown 模板样式）属实现层面，由对应 Agent 在冻结契约内自行决定，无需上层决策。

---

## 8. 最终结论

**READY_WITH_CONDITIONS**

判断依据：

1. **环境可用、无需变更架构**：Docker 29.9.2 + Compose v5.6.1 可用（rootless，本项目无特权需求）；`python:3.12-slim` 可解析；GitHub REST API、codeload ZIP、PyPI 均实测可达；无代理干扰。已冻结技术栈全部可在单容器内自洽运行，不需要 Redis/Celery 等额外基础设施。
2. **唯一环境硬约束已识别**：宿主无 pip/uv/无任何 Python 三方库，因此开发与测试必须在容器内闭环。这属工程组织问题，不构成阻塞，但 BE-01 必须在 `Makefile`/文档中明确，否则各 Agent 会各自尝试在宿主装包并失败。
3. **存在 8 项 BLOCKER 契约缺口**（GAP-001…008），集中在：类别枚举与权重、Scanner 输入输出、同步/异步边界、`FileInventory` 形态、扣分常量与唯一计算入口、指纹与去重、缓存键、统一错误码。这些若不在 BE-01 冻结，BE-02…BE-08 的并行产出将无法拼接（且返工成本高于前置定义）。
4. **有 11 项 REQUIRED 缺口**（GAP-009…019），对"分数是否可信"影响最大的是覆盖率契约、不适用类别处理、Gitleaks 降级语义与精度舍入；建议在 BE-01 中一并冻结，避免 BE-05/06 二次返工。
5. **未验证项已明确标注**：gitleaks v8.30.1 的 CLI 参数、所有 Python 依赖的实际安装与运行、SSE 实际推送行为，本阶段均未执行验证（受阶段约束）。这些不影响"可以开工"的判断，但 BE-01/BE-04 首次落地时必须各做一次冒烟，不得把本报告的推断当作已验证结论。
6. **产品语义风险已识别**：Commit ZIP 仅含已提交文件，`.env` 若未提交则不可见。报告文案与"敏感信息检测"的能力声明必须在 BE-01 的契约文档中约束，否则后续对外口径会失真。

进入 BE-01 的前置条件：D1 与 D4 需给出结论（其余 D 项可延后）。BE-01 完成后按 §5.5 的五条标准验收，即可放行 BE-02…BE-08 并行。

---

## 附录 A：本阶段实际执行的操作

| 类型 | 操作 |
|---|---|
| 只读 | `ls`、`git status/remote/log`、`cat .cnb.yml`、`python3 -c` 探针、`docker --version`、`docker compose version`、`docker info`、`docker manifest inspect`（不拉镜像、不起容器） |
| 只读查询 | GitHub API：仓库元数据、commit、rate_limit | 
| 单向下载 | `codeload` 下载 `octocat/Hello-World` 单个 commit ZIP（487 B），仅用于结构验证 |
| 只读查询 | PyPI JSON API 查 14 个包的最新版本；GitHub API 查 gitleaks release 元数据 |
| 未执行 | 安装任何依赖、构建/启动容器、运行 gitleaks、启动服务、调用真实 LLM API、任何写操作（除本报告） |
