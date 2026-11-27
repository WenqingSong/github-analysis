# BE-04 实施报告：可移植性与敏感信息安全扫描

- 日期：2026-11-26
- 角色：BE-04（Portability & Security Scanner）
- 运行环境：`repolens-api:dev`（Python 3.12.16 / Gitleaks 8.30.1，既有镜像，未重装）
- 公共契约：**未修改**（`public_contract_modified: false`）
- 真实 AI 调用：0（`real_ai_calls: 0`）

---

## 1. 结论摘要

| 项 | 结果 | 证据 |
|---|---|---|
| PortabilityScanner（PTH-001…005） | ✅ PASS | 81 个单元测试；含引号含空格路径、JSON 转义、Shell、Docker WORKDIR、URL/相对路径/正则误报用例 |
| SecurityScanner（SEC-001…010） | ✅ PASS | 214 个离线单元测试（`FakeSecretEngine`） |
| Gitleaks 真实集成 | ✅ PASS | 14 个集成测试；真实 8.30.1 二进制，含风险/无风险/故障/超时/取消/配置隔离；含 BE-05 聚合衔接 |
| 脱敏 | ✅ PASS | 序列化 Finding、最终 Report、日志、异常消息均无人工构造密钥 |
| 跨引擎去重 | ✅ PASS | 同一密钥合并为一条 Finding，`sources` 同时含 `CUSTOM_RULE` 与 `GITLEAKS`，指纹与自定义侧一致 |
| 全量测试 | ✅ 1629 passed / 0 failed / 1 skipped | `docker compose run --rm api pytest` |
| Lint | ✅ `ruff check app tests` 全绿 | BE-04 文件同时通过 `ruff format --check` |

> 唯一 skip 为既有 `test_github_live_smoke.py`（默认禁网）。全量套件中的 7 个 BE-03 文件存在既有 `ruff format` 漂移，非 BE-04 引入、未越权修改。

---

## 2. 交付文件

```text
backend/app/domain/scanners/security/
├── __init__.py          # 公共导出
├── rules.py             # SEC-001…010 元数据、Gitleaks 别名/严重级映射
├── context.py           # 文档/示例/测试/.env 模板上下文分类（只降置信度，不丢弃）
├── placeholders.py      # 占位符/环境变量引用/表达式/熵判定、span 掩码
├── detectors.py         # 自定义凭据检测器（逐行 + 私钥整块）
├── findings.py          # FindingAccumulator、指纹构造、路径脱敏
├── dedup.py             # 自定义规则 ↔ Gitleaks 专项去重
└── scanner.py           # SecurityScanner（覆盖率/降级/规则结果）

backend/app/infrastructure/security/
├── __init__.py
├── redactor.py          # HmacRedactor（HMAC-SHA256 + 凭据模式擦除）
└── gitleaks.py          # GitleaksSecretEngine（真实子进程、受控配置、有界输出、超时/取消）

backend/app/domain/scanners/portability/
├── patterns.py          # 新增引号路径（含空格）识别；PTH-005 标签复用
├── scanner.py           # 新增 Dockerfile WORKDIR 跳过（含 Windows WORKDIR）
└── __init__.py          # 导出 dockerfile_instruction

backend/tests/unit/scanners_security/      # 214 个离线单测
backend/tests/integration/security/        # 14 个集成测试（真实 Gitleaks + BE-05 衔接）
backend/tests/unit/scanners_portability/   # 81 个测试（新增 19 个引号/ WORKDIR 用例）
docs/development/BE-04_REPORT.md
```

未修改：`domain/models/**`、`domain/ports/**`、`domain/enums.py`、`core/**`、
`rules/canonical.py`、`tests/{conftest.py,factories,fakes,contracts}`、Dockerfile、
Compose、依赖锁文件、评分引擎。

---

## 3. 路径规则矩阵（PTH-001…PTH-005）

| 规则 | 目标 | 识别要点 | 严重级 / 置信度 | 误报控制 |
|---|---|---|---|---|
| PTH-001 | Windows 绝对路径 | 盘符 + `\`/`/`；支持 JSON/C 双反斜杠、引号含空格 | 用户目录/Program Files = HIGH；普通盘符 = MEDIUM | 不匹配 `C:` 单独出现；拒绝 glob/正则；`AKIA…` 等词内不误判 |
| PTH-002 | macOS 用户目录 | `/Users/<name>/…` | HIGH / HIGH | 排除 `/Users/Shared`、`/Users/<user>` 占位名；要求至少一层子路径 |
| PTH-003 | Linux 用户目录 | `/home/<name>/…` | HIGH / HIGH | 排除 `/home/user` 等占位名；要求至少一层子路径 |
| PTH-004 | UNC 网络路径 | `\\host\share\…`；支持 JSON 四反斜杠 | HIGH / HIGH | 排除 `localhost`/`server` 等文档主机；要求具体 host + share |
| PTH-005 | 其他环境绑定路径 | `/mnt/<drive>`、`/Volumes/…`、`/media/…`、`/cygdrive/…`、`/opt/homebrew/…`、`~/…` | MEDIUM / MEDIUM；`~/` = LOW | 要求具体卷/目录；`~/` 视为惯用写法仅提示 |

上下文与误报策略（`scanner.py`）：

- **文档**（`*.md`/`*.rst`/`docs/**`/README 等）不做路径风险判定：文档中的他人路径是合法示例。
- **Dockerfile**：POSIX 绝对路径视为镜像内部路径（`WORKDIR /app`、`COPY . /home/app` 不报）；
  新增：`WORKDIR C:\app` 同样跳过；`RUN cd C:\Users\dev` 仍会报告。
- **示例/测试目录**：保留检测，仅把 HIGH 置信度降为 MEDIUM。
- **注释行**：不参与判定（`# old checkout: /Users/...`）。
- **URL 路径**：`https://…/Users/…`、`file:///…`、协议相对 URL 不报。
- **系统约定路径**：`/usr/bin/env`、`/etc/nginx`、`/var/log`、`/run` 不报。
- **正则/glob**：token 内含 `* ? [ ] ( ) { } | ^ $ +` 或后接 `\*`/`/[` 时拒绝。
- **引号含空格**：`"C:\Program Files\My App"`、`"/home/dev/My Project"` 整段识别，
  避免截断为 `C:\Program` 导致指纹错误合并。
- **相对路径**：`src/app/main.py`、`./x` 不匹配任何根。

---

## 4. 安全规则矩阵（SEC-001…SEC-010）

| 规则 | 检测对象 | 指纹 family | 严重级 / 置信度 | 判定要点（非关键词即高危） |
|---|---|---|---|---|
| SEC-001 | OpenAI API Key | `openai-api-key` | CRITICAL / HIGH | `sk-` + ≥20 位、字母+数字、熵 ≥3.2；拒绝 `sk-xxx`/`<your-key>`/变量引用 |
| SEC-002 | 腾讯云 AKID | `tencent-cloud-secret-id` | CRITICAL / HIGH | `AKID` + 28–40 位、字母+数字、熵 ≥3.0 |
| SEC-003 | AWS 凭据 | `aws-access-token` / `aws-secret-access-key` | CRITICAL / HIGH | `AKIA/ASIA/ABIA/ACCA`+16；`secret_access_key` 40 位；排除 `EXAMPLE` 文档值 |
| SEC-004 | GitHub Token | `github-token` | CRITICAL / HIGH | `gh[pousr]_`+36、`github_pat_`+82；熵 ≥3.0 |
| SEC-005 | Bearer Token | `hardcoded-bearer-token` | HIGH / HIGH | `Bearer <≥16 位>` 或 `bearer_token=`；拒绝 `<token>`/`${}`/`YOUR_TOKEN` |
| SEC-006 | 真实私钥 | `private-key` | CRITICAL / HIGH | PEM/OpenSSH 私钥块；body ≥100、base64、熵 ≥4.0；排除 PUBLIC KEY/证书/短样例 |
| SEC-007 | `.env` 入库 | `committed-env-file` | 有字面值 HIGH / 否则 MEDIUM；置信度 MEDIUM / LOW | 非模板 `.env*`；文件级证据（无行号/片段） |
| SEC-008 | 明文数据库密码 | `plaintext-db-password` | HIGH / HIGH 或 MEDIUM | 需 DB 上下文（键名或行内 db/sql/jdbc…）；拒绝引用/函数/类型/全大写变量名 |
| SEC-009 | 含凭据连接串 | `database-connection-string` | 强密码 CRITICAL / 否则 HIGH；HIGH | `scheme://user:pass@host`、`?password=`；密码非占位符；哈希仅覆盖密码 |
| SEC-010 | Gitleaks 补充 | 依 Gitleaks 规则（`aws-access-token`/`openai-api-key`/`github-token`/`private-key`/`generic-api-key`/其他） | 高信号 CRITICAL、generic MEDIUM、其他 HIGH | 未被任何自定义规则覆盖的引擎命中；保留 `gitleaks.<rule>` 溯源 |

上下文策略：`docs/`、`examples/`、`tests/`、`.env.example` 中的真实格式凭据**仍然报告**，
仅将置信度降一档（HIGH→MEDIUM）；严重级不变。`.env.example` 中的占位符不产生 Finding。

`.env` 与文件内敏感内容的分工：

- `.env` 存在但无可识别凭据 → SEC-007（文件级证据）。
- `.env` 内存在 SEC-001…006/008/009 命中 → 仅报告内容规则；SEC-007 标记 `PASS` 并在消息中说明
  “已由内容规则覆盖，避免重复扣分”（`BE04-ENV-FILE-SUPPRESSED` 诊断）。
- 被禁用的内容规则不会“掩护” `.env`：SEC-007 仍会报告。
- Gitleaks 在 `.env` 中发现的 SEC-010 同样会抑制该文件的 SEC-007。

---

## 5. Gitleaks 实际集成（8.30.1）

### 5.1 首先执行的命令与实测结果

```bash
docker compose run --rm api gitleaks version
# 8.30.1

docker compose run --rm api gitleaks dir --help
# Usage: gitleaks dir [flags] [path]      （别名 dir, file, directory）
```

从 `--help` 得到并实际使用的参数：

| 参数 | 用途 | 实测行为 |
|---|---|---|
| `-c/--config` | 受信任服务端配置 | 优先于 `GITLEAKS_CONFIG`、`GITLEAKS_CONFIG_TOML`、`(target)/.gitleaks.toml` |
| `-i/--gitleaks-ignore-path` | 指向空目录 | 仓库内 `.gitleaksignore` 不生效 |
| `--ignore-gitleaks-allow` | 忽略 `gitleaks:allow` 注释 | 实测：不加时注释可完全屏蔽命中 |
| `--redact` (=100%) | 报告/日志脱敏 | 实测 JSON 中 `Secret`、`Match` 均为 `REDACTED` |
| `--report-format json` / `--report-path -` | 报告写 stdout | JSON 在 stdout，日志在 stderr |
| `--exit-code 1` | 有命中返回 1 | 无命中 0；配置错误也返回 1 且 stdout 为空（必须解析 JSON 区分） |
| `--timeout` | 引擎内部超时 | 与外部截止时间双保险 |
| `--max-target-megabytes` | 单文件上限 | 与 staging 阶段的实际大小一致 |
| `--no-banner` / `--no-color` / `--log-level error` | 降噪 | 不打印完整 stdout/stderr |

### 5.2 实际命令向量（无 Shell 拼接）

```text
gitleaks dir <staging>/repo
  -c <staging>/config/repolens.toml
  -i <staging>/ignore
  --ignore-gitleaks-allow
  --redact
  --report-format json
  --report-path -
  --no-banner
  --no-color
  --log-level error
  --max-target-megabytes <n>
  --timeout <秒>
  --exit-code 1
```

- `subprocess.Popen(argv, shell=False, stdin=DEVNULL, start_new_session=True)`；
- 清理 `GITLEAKS_CONFIG` / `GITLEAKS_CONFIG_TOML` / `GITLEAKS_IGNORE` / `GITLEAKS_BASELINE` 环境变量；
- `[extend] useDefault = true` 的受信任配置，仓库 `.gitleaks.toml` 不参与；
- 进程组 `SIGTERM` → 0.5 s → `SIGKILL`，随后 `wait()` 回收，再删除 staging；
- stdout 上限 8 MiB、stderr 上限 64 KiB；超限视为工具故障，不输出完整日志。

### 5.3 扫描范围与生命周期

- 只写入 `eligible=True ∧ is_text=True ∧ 无 read_error` 的 inventory 条目；
- 内容经 `FileReader` 读取，因此 `max_text_bytes`/解码失败等策略与其它扫描器一致；
- 额外硬上限：20 000 文件 / 256 MiB staging（超限 → `available=False`，不静默缩小范围）；
- staging 为 0700 私有临时目录，路径 `resolve()` 后校验未逃逸；
- **进程结束并回收后才删除 staging**（`finally` 顺序保证）。

---

## 6. 真实 Gitleaks 冒烟测试结果

### 6.1 直接 CLI（人工构造的无效 AWS Key）

```text
rc=1
matches 1
aws-access-token 1 secret=REDACTED match=REDACTED
```

### 6.2 通过 GitleaksSecretEngine

```text
available: True error: None
matches: [('gitleaks.aws-access-token', 'app/config.py', 1)]
secret_hash_recovered: True
raw_secret_in_json: False
work_root_entries: []
```

- `secret_hash` 与 `HmacRedactor.hash_secret("<合成测试样本>")` 完全一致
  → 源码位置恢复成功，可与自定义 SEC-003 合并为同一指纹；
- 私有 PEM 冒烟同样一致：`gitleaks.private-key` 的 hash 与自定义 SEC-006 相同；
- 容器临时目录无残留。

### 6.3 集成测试覆盖

| 场景 | 结果 |
|---|---|
| 无风险仓库（rc=0） | `available=True`、`matches=()` |
| 风险仓库（rc=1） | 命中 + HMAC + 脱敏片段 |
| 嵌套路径 / `.env` | 路径与 inventory 一致 |
| 仓库自带 `.gitleaks.toml`（allowlist `.*`）+ `.gitleaksignore` + `gitleaks:allow` | 仍全部命中 |
| 不存在二进制 | `available=False`，`error` 以 `unavailable:` 开头 |
| 损坏二进制（rc=3） | `available=False`，`failed:` |
| 非法 JSON 报告 | `available=False`，`failed:` |
| 超时（0.4 s 假二进制） | 快速返回 `timeout:`，进程已死，staging 已清理 |
| 取消（线程 + CancellationToken） | 返回 `cancelled:`，进程组已终止，staging 已清理 |
| 二进制/read_error 条目不扫描 | `matches=()` |
| SecurityScanner + 真引擎 | SEC-003 `sources={CUSTOM_RULE,GITLEAKS}`、SEC-002 自定义、SEC-007 存在、无密钥泄漏 |

---

## 7. 脱敏设计与验证证据

### 7.1 构造前脱敏（不是“输出时再说”）

- 检测器在生成 `Candidate` 前，先用 `mask_span(line, start, end)` 把命中区间替换为 `<REDACTED>`，
  再经 `Redactor.redact()` 二次擦除 → `Candidate` 只含脱敏片段与 HMAC。
- `FindingAccumulator.build()` 对 `title`、`description`、`remediation` 再次调用 `redact()`；
  `Finding` 模型本身禁止明文字段，`Evidence.redacted` 强制为 `True`。
- `file_path`：逐段脱敏；若某段因含凭据而变化，则替换为 `REDACTED.<ext>`，
  在保留可读性的同时不泄漏值。
- 异常/引擎错误：`redact(f"{type}: {message}")`，诊断消息截断至 1 000 字符。
- Gitleaks 片段：只有当日志脱敏器确实改写了该行时才附带源码上下文；否则只给
  `<REDACTED> (rule-id)`，避免“未知高熵 token + 错误列号”导致部分泄漏。
- 私有钥片段：仅 `-----BEGIN … PRIVATE KEY----- [redacted private key body]`。

### 7.2 HmacRedactor

- `hash_secret = HMAC-SHA256(EVIDENCE_HMAC_KEY, value)[:32]`；
- `from_settings(settings)` 使用 `Settings.evidence_hmac_key_bytes`（生产缺失时启动即失败）；
- 覆盖：AWS/OpenAI/GitHub/GitHub fine-grained/腾讯 AKID/Bearer/URI userinfo/带引号赋值/私钥块；
- 与全局日志过滤器关系：先跑 BE-04 的强模式，再跑 `core.logging.redact_text`。
  原因：全局过滤器会把 `Authorization: Bearer` 的 `Bearer` 单独替换，反而把 token 留在行内。

### 7.3 验证证据

- `result.model_dump_json()` 中不出现任何人工构造密钥（`leaked(result) == []`）；
- `json.dumps(Report.model_dump(mode="json"))`（经 `FakeReportStore` 持久化后）同样不含密钥；
- `caplog` 捕获的安全扫描日志不含密钥；
- 引擎异常消息含密钥时，诊断与序列化结果均不含；
- 私有钥 body、Bearer token、DB URI 密码均有专项断言。

---

## 8. 跨引擎去重实现

### 8.1 身份与指纹

- 指纹唯一入口：`app.domain.rules.canonical.build_fingerprint`（未重复实现）。
- 自定义命中：`fingerprint = build_fingerprint(SECURITY, family, path, "h:"+HMAC(secret))`。
- Gitleaks 命中：`--redact` 后没有明文，按以下顺序恢复身份：
  1. 用 `File` + `StartLine`/`EndColumn` 从**可信源码**切片，校验为合法 token → `HMAC(切片)`；
  2. 多行私钥 → 提取 PEM body，压缩空白后 `HMAC(body)`；
  3. 列号不可用（如 `generic-api-key` 覆盖整行）→ `HMAC("gitleaks-location|rule|path|line|cols|redacted-match")`。
- 合并后的 Finding 始终使用**自定义规则的 family 与身份**，因此指纹与自定义单独扫描时完全一致
  （有测试断言 `before == after`）。

### 8.2 关联顺序（`dedup.py`）

1. **同路径 + 同 HMAC** → 同一密钥（最强）。
2. **同路径 + 同一 family + 证据行区间重叠** → 同一位置。
3. **`generic-api-key`**：仅当该行只有一个自定义候选时合并；多个候选视为歧义，不合并。
4. 仅文件相同**绝不**合并；同一行多个不同凭据不合并。
5. 合并时：
   - `sources` 补充 `GITLEAKS`（去重）；
   - 保留语义更强的自定义 `rule_id`；
   - 补齐有效证据位置；
   - **同一位置的引擎命中不增加 `occurrence_count`**，避免同一密钥被扣两次分；
   - 不同位置才累加 occurrence。
6. 未匹配的引擎命中 → SEC-010（family/severity 按 Gitleaks 规则映射）。

### 8.3 与 BE-05 的边界

- BE-04 只做“自定义 ↔ Gitleaks”专项合并；
- 全局按 fingerprint 合并、去重计数、扣分仍由 BE-05 的 `RiskAggregator` 负责；
- 本模块不计算任何分数。

---

## 9. 降级与覆盖率

| 场景 | ScannerStatus | engine_statuses | 规则语义 |
|---|---|---|---|
| 全部文件读取成功 + Gitleaks OK | `success` | `builtin=OK, gitleaks=OK` | FAIL/PASS 完整 |
| Gitleaks 不存在 | `partial` | `gitleaks=UNAVAILABLE` | 自定义结果保留；SEC-010 = `NOT_EVALUATED` |
| Gitleaks 崩溃/非法报告 | `partial` | `gitleaks=FAILED` | 同上 |
| Gitleaks 超时/取消 | `partial` | `gitleaks=DEGRADED` | 同上 |
| 截止时间耗尽 | `partial` | `builtin=DEGRADED` | 未完成规则 = `NOT_EVALUATED`；`DEADLINE_EXCEEDED` |
| 文件过大/解码失败 | `partial` | `builtin=OK` | 无可证据的规则 = `NOT_EVALUATED`（不得 PASS） |
| 命中/发现上限 | `partial` | `builtin=DEGRADED` | `TRUNCATED` / limitation |
| 内部异常 | `failed`（无 findings） | `builtin=FAILED` | 全部 `NOT_EVALUATED` |

`CoverageContribution`：`files_considered = files_scanned + files_unscanned`；
`files_excluded` 覆盖二进制/不可扫描项；`skipped_reasons` 使用冻结词表
（`TOO_LARGE`/`DECODE_FAILED`/`UNSUPPORTED`/`DEADLINE_EXCEEDED`/`TRUNCATED`）。
Gitleaks 不可用时 `limitations` 明确写出，BE-05 不会得到 `COMPLETE`。

---

## 10. 资源释放机制

1. `GitleaksSecretEngine.scan_with_budget` 用 `tempfile.mkdtemp` 创建 0700 根目录；
2. 扫描目录、受信任配置目录、空 ignore 目录均在根目录内；
3. `_run` 在 `finally` 中 `SIGTERM` 进程组 → 0.5 s → `SIGKILL` → `wait()`；
4. reader 线程在 stdout/stderr 关闭后 join；
5. 只有以上步骤完成后，`scan_with_budget` 的 `finally` 才 `shutil.rmtree(root)`；
6. 快照由 BE-07/BE-02 在 `finally` 中 `release`；本引擎不持有、不删除快照；
7. 取消发生在 staging 阶段时同样不会启动子进程；取消发生在运行阶段时先杀进程再删目录。

---

## 11. 导入路径与 BE-09 装配要求

```python
from app.domain.scanners.portability import PortabilityScanner
from app.domain.scanners.security import SecurityScanner
from app.infrastructure.security import GitleaksSecretEngine, HmacRedactor
```

装配示例：

```python
redactor = HmacRedactor.from_settings(settings)          # EVIDENCE_HMAC_KEY
engine = GitleaksSecretEngine(
    redactor,
    binary="gitleaks",
    timeout_seconds=settings.scan_timeout_seconds,
    work_root=settings.work_dir,                          # 建议放受管卷
)
scanners = [
    # … BE-03 扫描器 …
    PortabilityScanner(redactor),
    SecurityScanner(engine, redactor),
]
```

要求：

1. `SecurityScanner` 必须注入真实 `SecretEngine`；构造时缺失会 `TypeError`，不会静默宣称完整覆盖。
2. `PortabilityScanner` 同样需要 `Redactor`。
3. `HmacRedactor` 每进程一个即可（无状态、线程安全）；`GitleaksSecretEngine` 可跨并发扫描共享
   （每次调用独立 staging 目录）。
4. 不要把两个扫描器注册为 `process_factory`：它们是协作式线程扫描器，
   Gitleaks 的可终止性由引擎内部的子进程边界保证。
5. `work_root` 建议使用 `Settings.work_dir`；默认使用系统临时目录。
6. 生产环境必须显式配置 `EVIDENCE_HMAC_KEY`（`Settings` 已强制）。
7. 引擎诊断只输出计数/状态/规则 id，不输出 stdout/stderr 全文。

---

## 12. 测试统计与覆盖

```text
BE-04 专属测试：309
├── tests/unit/scanners_security        214  （离线，FakeSecretEngine）
├── tests/integration/security           14  （真实 Gitleaks 8.30.1 + BE-05 衔接）
└── tests/unit/scanners_portability      81  （含 BE-04 新增 19）

全量：1629 passed / 0 failed / 1 skipped（既有 live GitHub 测试）
```

覆盖矩阵：

| 要求 | 用例 |
|---|---|
| 五类路径规则 | `test_path_patterns.py` 正向/负向/引号含空格/JSON/UNC/WSL |
| 十类安全规则 | `test_detectors.py`、`test_security_scanner.py`（SEC-010 走 FakeEngine 与真引擎） |
| 文档占位符 | `test_documented_placeholders_generate_no_candidates`、逐规则 placeholder 参数化 |
| 环境变量引用 | `is_env_reference` 参数化 + SEC-001…009 负向 |
| 多种编码/转义 | JSON `\\`、单/双引号、YAML `key: '…'`、Shell `export`、嵌套 JSON |
| Docker 正常路径 | `WORKDIR /app`、`COPY . /home/app`、`WORKDIR C:\app` |
| 正常 URL | `https://…/Users/…`、`file:///…`、协议相对 URL |
| `.env` / `.env.example` | 文件级、内容级、抑制、模板、tests 下的 `.env` |
| Gitleaks 正常/风险退出 | `test_no_risk…`、`test_dummy_aws_key…` |
| Gitleaks 故障 | 不存在、rc=3、非法 JSON |
| 子进程超时/取消 | 假二进制 + PID 存活断言 + staging 清理 |
| 跨引擎去重 | 同 hash、位置回退、generic、私钥、不同密钥/文件/歧义 |
| 不同凭据不误合并 | 同文件不同行、同行多凭据、不同文件 |
| 报告/日志/异常脱敏 | ScannerResult、Report 持久化、caplog、异常消息 |
| 不可信配置隔离 | `.gitleaks.toml` allowlist + `.gitleaksignore` + `gitleaks:allow` |
| 部分扫描语义 | 不可用/失败/超时/截止/超限/未读文件 |
| BE-05 聚合衔接 | `test_aggregation_handoff.py`：COMPLETE 覆盖、指纹唯一、sources 合并、无重复计数 |

---

## 13. 已知限制（诚实记录）

1. **Gitleaks 内嵌规则自带 path allowlist**（如 `@octokit/auth-token/README.md`）。
   仓库自带的配置/ignore/注释已被隔离，但内嵌 allowlist 属于服务端规则，无法在不 vendoring
   整套规则的前提下修改；该路径上的密钥可能漏检。
2. `--redact` 会移除原始值，身份恢复依赖列号。非 ASCII 前缀、跨行匹配或未来列语义变化时
   退化为“位置 HMAC”；此时跨引擎合并依赖路径+行+规则族，指纹仍稳定，但不是密钥派生。
3. 同一行存在两个不同长 token 且只被 `generic-api-key` 命中时，关联存在歧义；
   当前选择不合并并额外产生 SEC-010，可能对其中一个 occurrence 重复计数（保守处理）。
4. 腾讯云 AKID 在 Gitleaks 8.30.1 默认规则中没有对应 rule，仅 SEC-002 可检测。
5. 私钥自定义检测覆盖 PEM/OpenSSH；PGP `PRIVATE KEY BLOCK`（带 header 的非纯 base64 body）
   不被自定义规则解析，Gitleaks 仍可能命中并走 SEC-010。
6. 裸用户目录（`/Users/dev`、`/home/dev`）与文档目录中的路径被有意忽略，以控制误报；
   `/opt/homebrew` 作为“系统约定但仍绑定机器”的路径保留为 MEDIUM。
7. 引擎不单独上报逐文件覆盖率；`CoverageContribution` 以自定义规则的实际读取为准，
   staging 因读取失败跳过的文件已计为 `files_unscanned`。
8. `SecretScanResult` 无“部分命中”字段：超时/取消时引擎丢弃已解析命中并返回 `available=False`；
   自定义规则结果仍完整保留。
9. 报告范围仅限该 commit 的快照，不包含 Git 历史或未提交文件。
10. `tests/integration/security` 需要镜像内的 gitleaks；在无二进制的宿主机会自动 skip。

---

## 14. 真实 AI Coding 错误（本次实际踩坑与修复）

| # | 错误假设/实现 | 实测结果 | 修复 |
|---|---|---|---|
| 1 | 认为 `--redact` 只影响日志 | JSON 报告中的 `Secret`/`Match` 也变成 `REDACTED` | 改为源码位置恢复 HMAC + 位置 HMAC 回退 |
| 2 | 用退出码 1 判断“有风险” | 配置加载失败同样 rc=1 且 stdout 为空 | 必须解析 JSON；空/非法 JSON = 工具故障 |
| 3 | 未显式传 `-c` | 仓库 `.gitleaks.toml` 的 `paths=[".*"]` 使全部命中消失（实测 0 条） | 写入受信任配置并传 `-c` |
| 4 | 未传 `--ignore-gitleaks-allow` | 行尾 `# gitleaks:allow` 可完全屏蔽命中 | 显式忽略 allow 注释 |
| 5 | 未设置 `-i` | 仓库 `.gitleaksignore` 可屏蔽引擎 | 指向空目录 |
| 6 | 先调用全局 `redact_text` | 它把 `Bearer` 单独替换，token 留在行内 | BE-04 强模式先执行，全局过滤器最后兜底 |
| 7 | 全大写 token 被当作环境变量名 | `AKIA…` 被拒 → AWS 漏检 | 环境变量名模式要求含 `_` 分段 |
| 8 | `\b` 能识别 `DB_PASSWORD` 中的 `db` | `_` 是单词字符，边界不成立 → SEC-008 漏检 | 键名分隔符归一化后再匹配 |
| 9 | SEC-008 与 SEC-009 同时命中 `?password=` | `_deduplicate` 保留先到的 SEC-008，SEC-009 被丢弃 | SEC-008 跳过 URI query 形式 |
| 10 | 合并时把引擎命中当作新 occurrence | 同一密钥 occurrence=2，可能被 BE-05 扣两次 | 同位置 `count=False` |
| 11 | `_standalone` 先加一次证据、`_merge` 再加一次 | 单命中 occurrence=2 | 只由 `_merge` 加证据 |
| 12 | Redis URI 空用户名被占位符逻辑拒绝 | `redis://:pass@` 漏检 | 仅在用户名非空时检查占位符 |
| 13 | 容器内 `app` 用户无法写 bind mount | `ruff --fix`/`format` Permission denied | 仅开发期以 `--user root` 执行格式化 |
| 14 | 工厂 `make_scan_context` 无法构造真正空 inventory 的快照 | `extracted_size_bytes>0` 校验失败 | 用“仅二进制”的 inventory 覆盖 `entries==0` 路径 |
| 15 | 从 `ports.support` 导入 `CancellationToken` | ImportError | 改为 `models.scanning` |

---

## 15. 最终摘要

```text
agent: BE-04
status: COMPLETED
portability_scanner: PASS
security_scanner: PASS
gitleaks_real_scan: PASS
redaction: PASS
cross_engine_deduplication: PASS
tests_passed: 1629
tests_failed: 0
public_contract_modified: false
real_ai_calls: 0
integration_ready: true
```

> `tests_passed` 为全量套件实际通过数；其中 BE-04 专属 309 个
> （214 安全单测 + 14 集成测试 + 81 路径单测）。
