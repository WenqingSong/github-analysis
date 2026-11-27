# BE-03 实施报告：技术栈识别、工程完整度与 Windows 平台检测

- 日期：2026-11-26
- 角色：BE-03（技术栈 / 完整度 / 平台兼容性）
- 写入范围：`backend/app/domain/scanners/{technology,completeness,platform}/`、`backend/tests/unit/{scanners_technology,scanners_completeness,scanners_platform}/`、本报告
- 公共契约：**未修改**（`app/domain/models/**`、`app/domain/ports/**`、`app/domain/enums.py`、`app/domain/rules/canonical.py`、`app/domain/scoring/**`、`app/core/**`、`tests/conftest.py`、`tests/factories/**`、`tests/fakes/**` 零改动）
- 真实 AI 调用：**0**；网络 / 数据库 / 任意文件系统访问：**0**
- 开发方式：`make_inventory` + `InMemoryFileReader` 内存 Fixture，不依赖 BE-02 / BE-04 的真实实现

---

## 1. 结论摘要

| 项 | 结果 |
|---|---|
| `DefaultTechnologyDetector`（多语言 / 多形态 / 库型 / 文档型 / 未知） | ✅ 实现并实测 |
| `CompletenessScanner`（CMP-001 … CMP-006） | ✅ 6/6 实现并实测 |
| `PlatformScanner`（PLT-001 … PLT-006） | ✅ 6/6 实现并实测 |
| 统一输出 `TechnologyProfile` / `DetectedProject` / `ScannerResult` / `Finding` / `RuleResult` | ✅ 全部经冻结模型构造（无 `model_copy`、无 dict 绕过） |
| 指纹 | ✅ 唯一入口 `app/domain/rules/canonical.build_fingerprint` |
| 取消 / 截止时间 | ✅ 协作式 `check_budget()`，超限输出 `NOT_EVALUATED` + `partial` |
| 评分 | ❌ 不涉及（不计算扣分与总分） |
| BE-03 专属测试 | **122 passed / 0 failed** |
| 全量测试 | **1382 passed / 1 skipped / 0 failed**（skip 为默认关闭的真实 GitHub live smoke；基线随并行 Agent 增长） |
| Ruff（BE-03 路径） | ✅ `All checks passed` |
| 公共契约修改 | **无** |

---

## 2. 文件清单

```text
backend/app/domain/scanners/
├── technology/
│   ├── __init__.py          # 公开导出（BE-09 装配入口）
│   ├── detector.py          # DefaultTechnologyDetector（项目切分 / profile 汇总）
│   ├── markers.py           # 清单名、语言扩展名、文档名、README 名的唯一字典表
│   ├── manifests.py         # 16 类清单解析器（防御式，绝不抛异常）
│   ├── entrypoints.py        # 启动入口证据（package.json scripts / main.go / main.rs / …）
│   └── support.py           # POSIX 路径运算 / ReadSession / Evidence / Finding / RuleResult 构造
├── completeness/
│   ├── __init__.py
│   ├── scanner.py           # CompletenessScanner（CMP-001…006 调度、覆盖度、预算）
│   ├── readme.py            # README 定位与中英文安装/运行/配置文案识别
│   ├── environment.py       # CMP-006 环境变量 / 外部服务 / 配置模板证据
│   └── rules.py             # 冻结规则元数据（rule_id / 标题 / 严重级 / 置信度 / 整改建议）
└── platform/
    ├── __init__.py
    ├── scanner.py           # PlatformScanner（PLT-001…006 调度、覆盖度、预算）
    ├── scripts.py           # .bat/.cmd/.ps1/.vbs 识别 + PowerShell 7 跨平台判定
    ├── commands.py          # Windows 专用命令（自动化表面 + spawn 上下文）
    ├── dependencies.py      # Windows 专有依赖 / TFM / 容器镜像 / 系统 API
    └── rules.py             # 冻结规则元数据

backend/tests/unit/
├── scanners_technology/     # repo_fixture.py + 2 个测试文件（33 例）
├── scanners_completeness/   # 3 个测试文件（44 例）
└── scanners_platform/       # 3 个测试文件（45 例）
```

> `support.py` 由三个 scanner 共享，但位于 `technology/` 下（BE-03 自己的写路径内），不再新增第四套公共模块。

---

## 3. 技术栈支持矩阵

### 3.1 语言 / 生态

| 生态（`Ecosystem`） | 检测到的语言 | 依赖清单（`ManifestKind`） | 启动入口证据 | 项目形态样例 |
|---|---|---|---|---|
| NODE | JavaScript、TypeScript | `package.json`（PACKAGE_JSON）、`package-lock.json` / `pnpm-lock.yaml` / `yarn.lock` / `bun.lockb`（锁文件→包管理器） | `scripts.start/dev/serve/preview`、`bin` | React/Express 应用、npm 库、npm workspaces |
| PYTHON | Python | `requirements*.txt`、`pyproject.toml`、`Pipfile`、`setup.py`、`setup.cfg` | `main.py`、`app.py`、`manage.py`、`wsgi.py`、`asgi.py`、`cli.py`、`run.py`、`server.py`、`__main__.py`、`[project.scripts]` | FastAPI/Django/Flask 应用、`src/pkg` 库 |
| JAVA | Java、Kotlin | `pom.xml`、`build.gradle(.kts)`、`settings.gradle(.kts)` | Maven `mainClass` / spring-boot 插件；Gradle `application` 插件 / spring-boot / `mainClass`；`static void main(` 源码 | Spring Boot 应用、Maven/Gradle 库 |
| GO | Go | `go.mod`、`go.sum` | `main.go` 且含 `func main()` | HTTP 服务、Go 库（无 main） |
| RUST | Rust | `Cargo.toml`、`Cargo.lock` | `[[bin]]`、`src/main.rs`、`src/bin/*.rs`；`src/lib.rs` → 库 | 二进制 crate、Rust 库 |
| DOTNET | C#、F#、Visual Basic | `*.csproj` / `*.fsproj` / `*.vbproj`、`*.sln`、`packages.lock.json` | `OutputType=Exe/WinExe`、`Program.cs`、`Main.cs` | ASP.NET 应用、类库、解决方案（多项目） |
| PHP | PHP | `composer.json`、`composer.lock` | —（库型默认） | Laravel 应用 |
| RUBY | Ruby | `Gemfile`、`Gemfile.lock` | `run.rb` 等命名入口 | Rails 应用 / gem 库 |
| OTHER | Shell（`.sh/.bash/.zsh`，仅当无更强语言时） | `Dockerfile` / `Containerfile`、compose YAML、`Makefile` | `run.sh`、`start.sh`、`Dockerfile CMD/ENTRYPOINT`、compose `command`/`image`、`Procfile`、Makefile `run:` | 容器化服务、脚本工具 |
| — | 无 | 无 | 无 | 纯文档仓库、未知技术栈 |

### 3.2 技术组件识别

| 类别（`TechnologyKind`） | 识别依据 | 覆盖示例 |
|---|---|---|
| `FRAMEWORK` | 清单依赖名片段 | FastAPI、Django、Flask、Streamlit、NestJS、Express、React、Vue、Svelte、Next.js、Spring Boot、Quarkus、Micronaut、Gin、Echo、Axum、Actix Web、ASP.NET Core、Laravel、Rails |
| `PACKAGE_MANAGER` | 清单种类 + 锁文件 | npm、pnpm、Yarn、Bun、pip、Poetry、Pipenv、uv、Cargo、Go modules、NuGet、Composer、Bundler |
| `BUILD_TOOL` | 清单种类 | Maven、Gradle、setuptools、Make |
| `CONTAINER` | `Dockerfile` / compose | Docker、Docker Compose |
| `LANGUAGE` | 扩展名 | 见 §3.1（含 Kotlin、F#、Visual Basic） |

`Technology.evidence_paths` 最多保留 5 条证据路径；`confidence` 在语言出现 1 次时为 `MEDIUM`，≥2 次为 `HIGH`。

### 3.3 项目形态判定

1. **子项目根发现**：非容器类清单所在目录（深度 ≤ 2，跳过 `dist/build/target/node_modules/vendor/...`）；无清单时退化为“顶层语言目录且 ≥2 个源文件”；清单的兄弟目录若含 ≥2 个源文件也视作同族成员（`packages/api` 无 `package.json` 的情况）。
2. **根项目**：根目录存在清单、根级源文件或 `src|app|lib|cmd|internal|pkg|...` 目录时成立。
3. **项目类型**（优先级从高到低）：
   - 无代码且无 compose → `UNKNOWN`；
   - 根聚合项目（存在子项目且自身无应用入口）→ `MONOREPO`；
   - 有 compose 且有代码/入口 → `SERVICE`；
   - 有应用入口 → `APPLICATION`；
   - 库声明（`package.json main/exports/types`、`pyproject [project]` 且无 scripts、`java-library`、`packaging=jar` 无 spring-boot、`Cargo [lib]` / `src/lib.rs`、`csproj` 无 `OutputType`、`go.mod`（未发现 `main` 包时）、composer/Gemfile）→ `LIBRARY`；
   - 其余有代码 → `APPLICATION`。
4. **Profile 汇总**：`is_monorepo = len(projects) > 1`（因此“同语言多子项目”必然 `is_monorepo=True`）；`is_multi_language = 去重语言数 ≥ 2`；`is_library_only = 全部项目都是 LIBRARY`；`is_documentation_only = 所有文件都是文档/中性文件`；`has_known_technology = 任一项目有语言或清单`。
5. **不使用 GitHub `primary_language`**：`detect(inventory, reader)` 的签名里没有 `RepositoryMetadata`（测试 `test_detector_input_has_no_github_metadata` 固化）。

**检测上限**（构造参数，见 §5）：`max_projects=40`、`max_manifests=80`、`max_entry_reads=40`、`max_technologies=24`。

---

## 4. 规则实现矩阵

### 4.1 工程完整度（CMP-001 … CMP-006）

所有规则消费 `ScanContext.technology`；仅当 profile 为空且非纯文档时，scanner 才本地回退检测（诊断码 `BE03-TECHNOLOGY-FALLBACK`）。

| 规则 | 触发条件（FAIL） | 证据形态 | 基础严重级 / 置信度 | 可能状态 | 不适用（NA）语义 |
|---|---|---|---|---|---|
| **CMP-001** README 缺失 | 仓库根（含 `docs/` 回退）无 `README.md/.rst/.txt/README/README.<locale>.md/.markdown/.adoc` | 空证据路径 `Evidence()`（无 path/line/snippet） | HIGH / HIGH | PASS, FAIL | 从不 NA |
| **CMP-002** 安装说明缺失 | README 无安装/依赖/环境准备章节**且**无包管理器安装命令 | README 行号 + 该行片段 | MEDIUM / HIGH（README < 8 行时 MEDIUM） | PASS, FAIL, NA, NOT_EVALUATED | 纯文档仓库；README 缺失（由 CMP-001 报告） |
| **CMP-003** 启动说明缺失 | README 无运行/使用章节**且**无真实启动命令 | README 行号 + 片段 | MEDIUM / HIGH（短 README 时 MEDIUM） | PASS, FAIL, NA, NOT_EVALUATED | 纯文档仓库；库型项目；README 缺失 |
| **CMP-004** 适用依赖清单缺失 | 项目所属生态没有任何“可解析”的依赖清单 | 空证据 + 描述中的期望路径（如 `requirements.txt`） | HIGH / HIGH | PASS, FAIL, NA, NOT_EVALUATED | 无任何生态（纯文档 / 未知技术栈） |
| **CMP-005** 适用启动入口缺失 | APPLICATION/SERVICE 项目无入口，且无 Dockerfile CMD/ENTRYPOINT、compose command/image、Procfile、Makefile run 目标 | 空证据（锚点为项目根） | MEDIUM / MEDIUM | PASS, FAIL, NA | 无 APPLICATION/SERVICE（库型、纯文档、MONOREPO 聚合根） |
| **CMP-006** 必要环境配置说明缺失 | 检测到 env 依赖/配置读取/compose 变量，且无 `.env.example` 等模板、无 README 配置章节/变量名 | 触发文件路径（≤20 条） | LOW / MEDIUM | PASS, FAIL, NA, NOT_EVALUATED | 纯文档仓库；无任何环境依赖 |

CMP-002/003 的中英文词表（节选）：`install/installation/setup/prerequisites/dependencies/getting started/quick start/build` 与 `安装/依赖/环境准备/准备工作/准备环境/快速开始/构建`；`run/usage/start/launch/serve/development` 与 `运行/启动/使用/执行/开发/如何运行/运行方式/使用方式`。仅“标题存在但无内容”不通过（`Section.has_content` 校验），纯叙述句中出现的 “installed” 也不通过（实测用例）。

CMP-006 的证据来源：`.env.example/.env.sample/.env.dist/.env.template`、`python-dotenv/pydantic-settings/dotenv/viper/godotenv` 等依赖、compose `environment:`、配置命名文件（`config/settings/env/application/app/main/index/server/bootstrap`）中的 `os.environ/os.getenv/process.env/System.getenv/env::var` 等读取、README 中的变量名。

### 4.2 Windows 平台检测（PLT-001 … PLT-006）

| 规则 | 检测内容 | 证据 | 严重级 / 置信度（分档） | 可能状态 |
|---|---|---|---|---|
| **PLT-001** `.bat` | 任意深度 `.bat` | 文件路径（行 1），同一规则合并为 1 条 Finding，`occurrence_count=文件数` | 唯一自动化 → MEDIUM/HIGH；与 POSIX/容器/Make/npm scripts 并存 → LOW/MEDIUM；仅在 `docs/examples` → LOW/LOW | PASS, FAIL |
| **PLT-002** `.cmd` | 同上 | 同上 | 同上 | PASS, FAIL |
| **PLT-003** `.ps1` | 任意深度 `.ps1`，并读取内容判定 PowerShell 7 | 文件路径（行 1） | `#Requires -Version 7` / pwsh shebang / `$PSVersionTable` / `$IsWindows` / README 声明 pwsh → INFO/MEDIUM；唯一自动化 → MEDIUM/MEDIUM；并存 → LOW/MEDIUM；文档目录 → LOW/LOW | PASS, FAIL |
| **PLT-004** `.vbs` | 任意深度 `.vbs` | 文件路径（行 1） | 唯一自动化 → MEDIUM/HIGH；并存 → LOW/MEDIUM；文档目录 → LOW/LOW | PASS, FAIL |
| **PLT-005** Windows 专用命令 | 自动化表面内的命令：taskkill、xcopy、robocopy、cmd.exe `/c` 或 `/k`、powershell.exe -command/file、schtasks、wmic、reg、net、sc、setlocal、`%~dp0`、`%APPDATA%` 等 `%VAR%`、`del/copy/move/dir` 的 Windows 开关、attrib、icacls、cscript、wscript、rundll32、msiexec、chcp、`pause >nul`、`start /wait` | 每个命令组一条 Finding：首次位置 + 全部命中（≤20 条，含行号与片段） | MEDIUM/HIGH；文档目录 → LOW/LOW | PASS, FAIL, NA（无自动化表面） |
| **PLT-006** Windows 专有依赖 / 系统接口 | ① 清单依赖白名单（pywin32、pywin32-ctypes、wmi、comtypes、winreg、node-windows、windows-registry、System.Windows.Forms、System.Management、WindowsDesktop.App、winapi、windows-sys、windows…）② `.csproj` 的 `-windows` TFM / .NET Framework TFM / WPF / WinForms / WindowsTargetPlatformVersion ③ Windows 容器基础镜像（`mcr.microsoft.com/windows`、`windowsservercore`、`nanoserver`）④ compose `platform: windows` ⑤ 源码 API（`import winreg/win32api/...`、`ctypes.windll`、`System.Windows.Forms`、`Microsoft.Win32.Registry`、`golang.org/x/sys/windows`） | 清单路径 / 源码行号 + 片段 | 强制依赖或 Windows TFM/镜像 → HIGH/HIGH；可选/平台门控（`sys_platform == "win32"`、`[target.'cfg(windows)']`、`optionalDependencies`、多目标含可移植 TFM、composer require-dev、node devDependencies）→ LOW/MEDIUM；源码 API → MEDIUM/HIGH；文档目录 → LOW/LOW | PASS, FAIL, NA（既无清单也无源码表面） |

**平台语义区分**（要求 §5.3）：

| 场景 | 结果 |
|---|---|
| Windows 脚本存在 | 对应 PLT-00x FAIL，Finding 记录路径 |
| 是唯一启动方式 | 严重级上升到 MEDIUM（`.ps1` 为 MEDIUM/MEDIUM） |
| 与 Linux/容器方案并存 | 严重级降到 LOW，消息明确说明“不是 Windows-only” |
| PowerShell 7 跨平台脚本 | 仍检测（FAIL），但严重级 INFO，消息说明 `pwsh` 可在 Linux/macOS 运行 |
| 可选平台专用依赖 | LOW/MEDIUM，说明“仅启用 Windows extra 时受限” |
| 强制平台专用依赖 | HIGH/HIGH，说明“按声明无法在 Linux/macOS 运行” |

---

## 5. Scanner 导入路径与构造参数

### 5.1 TechnologyDetector

```python
from app.domain.scanners.technology import DefaultTechnologyDetector

detector = DefaultTechnologyDetector()          # detector_id="technology", version="1.0.0"
profile = detector.detect(inventory, reader)    # 同步；只读 FileInventory + FileReader
```

| 构造参数（keyword-only） | 默认 | 含义 |
|---|---|---|
| `max_projects` | 40 | 最多输出的 `DetectedProject` 数 |
| `max_manifests` | 80 | 每个项目最多解析的清单数 |
| `max_entry_reads` | 40 | 入口文本探测的最大读取文件数 |
| `max_technologies` | 24 | 每个项目的 `Technology` 上限 |
| `now` | `datetime.now(timezone.utc)` | 注入 `detected_at`（测试确定性） |

辅助导出：`parse_manifest(entry, reader) -> ParsedManifest`、`ParsedManifest`（供同包 scanner 复用，不对外承诺稳定）。

### 5.2 CompletenessScanner

```python
from app.domain.scanners.completeness import CompletenessScanner

scanner = CompletenessScanner()                 # scanner_id="completeness",
                                                # category=RiskCategory.COMPLETENESS, version="1.0.0"
result = scanner.scan(context)                  # -> ScannerResult
```

| 构造参数（keyword-only） | 默认 | 含义 |
|---|---|---|
| `max_manifests` | 80 | CMP-004/006 解析的清单上限 |
| `max_config_files` | 80 | CMP-006 配置候选文件读取上限 |
| `fallback_detection` | True | `ctx.technology` 为空时本地调用 detector |

内部规划上限：`_MAX_PLANNED_FILES = 250`（README + 清单 + 配置候选）。

### 5.3 PlatformScanner

```python
from app.domain.scanners.platform import PlatformScanner

scanner = PlatformScanner()                     # scanner_id="platform",
                                                # category=RiskCategory.PLATFORM, version="1.0.0"
result = scanner.scan(context)                  # -> ScannerResult
```

| 构造参数（keyword-only） | 默认 | 含义 |
|---|---|---|
| `max_manifests` | 80 | PLT-006 解析清单上限 |
| `max_command_files` | 200 | 自动化表面 / 源码表面的读取上限（超出写入 `coverage.limitations`） |
| `max_script_reads` | 60 | `.ps1` 跨平台内容探测读取上限 |

规则常量导出：`app.domain.scanners.completeness.rules.ALL_COMPLETENESS_RULES`（CMP-001…006，有序）与 `app.domain.scanners.platform.rules.ALL_PLATFORM_RULES`（PLT-001…006，有序）。

---

## 6. 项目类型与不适用规则语义

| 仓库形态 | 判定来源 | CMP-003 | CMP-005 | CMP-006 | PLT 维度 |
|---|---|---|---|---|---|
| 应用型（Node/Python/Java/Go/Rust/.NET） | 有应用入口 | 适用（读 README） | 适用 | 视 env 依赖 | 全部适用 |
| 服务型（compose/容器） | compose + 代码 | 适用 | 适用（compose command/image 可为入口） | 视 compose env | 全部适用 |
| 库型（`is_library_only=True`） | 清单声明 / `__init__.py` / `src/lib.rs` | **NA**（无启动流程） | **NA**（无启动入口） | 视 env 依赖（库也可能读 env） | 全部适用 |
| 同语言 Monorepo | ≥2 项目，单一语言 | 适用 | 每个 APPLICATION 成员适用；聚合根与 LIBRARY 成员 NA | 适用 | 全部适用 |
| 多语言 Monorepo | ≥2 项目，≥2 语言 | 适用 | 同上 | 适用 | 全部适用 |
| 多个独立子项目 | ≥2 子项目根 | 适用 | 每个 APPLICATION 项目 | 适用 | 全部适用 |
| 纯文档仓库（`is_documentation_only=True`） | 仅 md/rst/txt/图片/许可证 | **NA** | **NA** | **NA** | **全部 NA**（`SUCCESS` + 空 findings，维度不适用由 BE-05 判定） |
| 未知技术栈（无项目） | 无可识别语言/清单 | 适用（若 README 存在） | **NA** | 通常 **NA**；若配置命名文件读取 env 则 FAIL | PLT-001…004 PASS；PLT-005/006 NA |

> 关键约束：`NOT_APPLICABLE` 只表达“对该仓库形态无意义”，绝不用来掩盖读取失败；读取失败/无法解析一律 `NOT_EVALUATED` 并使 `ScannerResult.status=partial`、`engine_statuses["builtin"]=DEGRADED`。

---

## 7. 证据、指纹与覆盖率实现要点

### 7.1 Finding

- 全部经 `make_finding(...)` 构造，指纹调用冻结实现：
  `build_fingerprint(category, rule_family=rule_id, path=anchor_path, evidence_identity)`，
  `evidence_identity = normalized_evidence_identity(normalized_snippet=identity_key, path=anchor)`。
- `identity_key` 用于同一规则在同一锚点上的多个缺陷（如每个 Windows 命令一组），保证指纹不碰撞。
- 缺失文件类 Finding 使用 `Evidence()`（无 path / line / snippet），符合冻结契约。
- `Finding.id = uuid5(NAMESPACE_URL, "…/be03/finding/<fingerprint>")`，同输入跨扫描稳定；`sources=(FindingSource.BUILTIN_RULE,)`；`occurrence_count >= len(evidence)`。
- 所有 Finding 带 `remediation`（来自 `RuleDefinition`），描述中包含可解释的原因与上下文（唯一入口 / 并存 / 平台门控 / 文档目录）。

### 7.2 RuleResult

- FAIL：`severity`/`confidence` 取该规则全部 Finding 的最高档，`evidence_count = max(1, len(findings))`。
- 非 FAIL：不带 severity/confidence，`evidence_count=0`。
- `NOT_EVALUATED`：`evidence_count=0`，消息说明原因（读取失败 / 清单不可解析 / 预算耗尽 / 规则异常）。
- `duration_ms` 按规则单独计时（`time.monotonic()` 差值，≥0），用于定位慢规则。

### 7.3 覆盖率

`ReadSession` 以“计划读取集合”为分母：

- `files_considered = files_scanned + files_unscanned`（模型不变量）；
- `files_excluded` = inventory 中不可分析条目数（忽略 `.git/node_modules/vendor/...` 之后）；
- `skipped_reasons` 使用冻结词表：`TOO_LARGE`、`DECODE_FAILED`、`EXCLUDED_PATTERN`、`UNSUPPORTED`、`DEADLINE_EXCEEDED`；
- `engine_statuses = {"builtin": OK|DEGRADED}`；
- `limitations` 记录截断（平台源码表面超过 `max_command_files`）等可解释限制。

### 7.4 取消与截止时间

- 每条规则前调用 `context.check_budget()`；平台扫描每 25 个文件再检查一次。
- 抛出 `ScanCancelledError` / `ScanDeadlineExceededError` 后：剩余规则全部 `NOT_EVALUATED`，`Findings` 为空，`status=partial`，`skipped_reasons` 记 `DEADLINE_EXCEEDED`，诊断码 `BE03-BUDGET-EXHAUSTED`。
- 规则内部未预期异常被捕获 → 单规则 `NOT_EVALUATED` + `EngineStatus.DEGRADED`（诊断码 `BE03-*-RULE-FAILED`），不向编排层抛裸异常。

---

## 8. 典型误报处理

| 可疑输入 | 处理 | 验证用例 |
|---|---|---|
| `.sln` 解决方案文件 | 仅作为 `.NET SOLUTION` 清单（不参与 CMP-004 依赖判定、不产生 PLT 风险） | `test_solution_files_and_backslashes_are_not_platform_risks` |
| 普通反斜杠路径 `C:\Users\dev\repo` | PLT 完全不匹配（硬编码路径属 BE-04 PTH 规则） | 同上 |
| 依赖名含 `win`：`darwin`、`window`、`winter` | 精确白名单匹配，绝不做 `"win" in name` 子串判断 | 同上 |
| 文本中提到 `taskkill is a Windows command` | 源码行必须同时出现 spawn API（`subprocess`/`child_process`/`ProcessBuilder`…）才算命中 | `test_plain_text_mention_is_not_a_command` |
| 注释行（`#`、`::`、`rem`、`//`）里的命令 | 跳过 | `test_commented_windows_command_is_ignored` |
| README 声明 “Windows, Linux, macOS with pwsh 7” | `.ps1` 归为跨平台 → INFO | `test_readme_pwsh_claim_marks_ps1_cross_platform` |
| `#Requires -Version 7` / `$PSVersionTable` / `$IsWindows` | 同上（INFO） | `test_ps1_targeting_powershell7_is_informational` |
| `docs/examples/*.bat` | LOW + LOW 置信度，不判为项目不可移植 | `test_windows_scripts_in_docs_are_low_confidence` |
| `sys.platform == 'win32'` / `#[cfg(windows)]` / `//go:build windows` 保护 | 该文件的 Windows API 命中被抑制 | `test_gated_windows_source_api_is_not_flagged` |
| `net8.0;net8.0-windows` 多目标 | 有可移植 TFM → 按可选依赖（LOW） | `test_multi_target_framework_with_portable_tfm_is_optional` |
| 空标题 “## Installation” 无内容 | 不算安装说明 | `test_empty_headings_do_not_count_as_instructions` |
| 叙述句 “was installed in 2020” | 不算安装说明 | `test_prose_mention_is_not_installation_instructions` |

---

## 9. 测试结果

执行环境：`docker compose run --rm api …`（`repolens-api:dev`，Python 3.12，镜像内实测）。

```text
$ pytest tests/unit/scanners_technology tests/unit/scanners_completeness tests/unit/scanners_platform
122 passed, 1 warning in 0.15s

$ ruff check app/domain/scanners/technology app/domain/scanners/completeness \
              app/domain/scanners/platform tests/unit/scanners_* 
All checks passed

$ pytest                      # 全量（交付时实测）
1382 passed, 1 skipped, 0 failed in 12.41s
```

> 全量用例数会随其他 Agent 合入而增长；BE-03 的 122 例只依赖 `tests/factories` + `tests/fakes` + 本目录 Fixture，可独立稳定复现。

| 测试文件 | 用例数 |
|---|---|
| `tests/unit/scanners_technology/test_technology_detector.py` | 20 |
| `tests/unit/scanners_technology/test_manifest_parsing.py` | 13 |
| `tests/unit/scanners_completeness/test_completeness_contract.py` | 12 |
| `tests/unit/scanners_completeness/test_completeness_rules.py` | 16 |
| `tests/unit/scanners_completeness/test_readme_rules.py` | 16 |
| `tests/unit/scanners_platform/test_platform_contract.py` | 17 |
| `tests/unit/scanners_platform/test_script_rules.py` | 11 |
| `tests/unit/scanners_platform/test_command_and_dependency_rules.py` | 17 |
| **合计** | **122** |

### 9.1 要求的 18 个场景 → 对应用例

| # | 场景 | 覆盖用例 |
|---|---|---|
| 1 | 完整 Node.js 应用 | `test_full_node_application` |
| 2 | 完整 Python 应用 | `test_full_python_application` |
| 3 | Java / Go / Rust / .NET 工程 | `test_java_maven_application`、`test_go_application`、`test_rust_binary`、`test_dotnet_application` |
| 4 | README 缺失 | `test_missing_readme_fails_cmp_001_with_empty_evidence_path`、`test_missing_readme_makes_content_rules_not_applicable` |
| 5 | 中文 README | `test_chinese_readme_install_and_run_pass`、`test_readme_variants_are_accepted[README.zh-CN.md]` |
| 6 | 安装或运行说明缺失 | `test_missing_install_and_run_sections_fail`、`test_empty_headings_do_not_count_as_instructions`、`test_prose_mention_is_not_installation_instructions` |
| 7 | 依赖清单缺失 | `test_missing_dependency_manifest_fails_cmp_004`、`test_monorepo_member_without_manifest_fails` |
| 8 | 无效依赖清单 | `test_unparsable_manifest_is_not_a_pass`、`test_invalid_json_is_reported`、`test_xml_doctype_is_rejected` |
| 9 | 纯文档仓库 | `test_documentation_only_repository`、`test_documentation_only_repository_is_not_penalised`、`test_documentation_only_repository_makes_dimension_not_applicable` |
| 10 | 库型工程 | `test_library_only_repository`、`test_rust_library_without_explicit_lib_section`、`test_node_library_marks_startup_rules_not_applicable`、`test_library_project_marks_startup_rules_not_applicable` |
| 11 | 同语言 Monorepo | `test_same_language_monorepo_is_still_a_monorepo` |
| 12 | 多语言 Monorepo | `test_multi_language_monorepo`、`test_multiple_independent_subprojects` |
| 13 | 四种 Windows 脚本 | `test_all_four_windows_script_types_are_detected`、`test_rule_ids_map_to_their_extension[.bat/.cmd/.ps1/.vbs]` |
| 14 | PowerShell 跨平台场景 | `test_ps1_targeting_powershell7_is_informational`、`test_readme_pwsh_claim_marks_ps1_cross_platform`、`test_powershell_as_only_automation_is_medium`、`test_posix_script_alongside_ps1_lowers_severity` |
| 15 | 同时存在 `.sh` 和 `.bat` | `test_shell_and_bat_coexistence_lowers_severity`、`test_dockerfile_counts_as_posix_alternative` |
| 16 | Windows 专有依赖 | `test_mandatory_windows_dependency_is_high_severity`、`test_platform_marked_dependency_is_optional`、`test_cargo_target_gated_windows_dependency_is_optional`、`test_csproj_windows_target_framework_is_mandatory`、`test_multi_target_framework_with_portable_tfm_is_optional`、`test_windows_container_base_image_is_detected`、`test_source_level_windows_api_is_detected` |
| 17 | 无效平台匹配误报 | `test_solution_files_and_backslashes_are_not_platform_risks`、`test_plain_text_mention_is_not_a_command`、`test_commented_windows_command_is_ignored`、`test_gated_windows_source_api_is_not_flagged` |
| 18 | 文件读取失败及扫描覆盖率贡献 | `test_unreadable_readme_is_partial_not_a_fake_pass`、`test_unreadable_powershell_script_is_partial`、`test_unreadable_manifest_degrades_gracefully`、`test_unreadable_manifest_is_not_silently_parsed`、`test_coverage_identity_and_excluded_files`、`test_coverage_identity`、`test_oversized_source_surface_is_declared_as_a_limitation` |
| 19 | 截止时间与取消 | `test_deadline_produces_not_evaluated_without_findings`（完整度/平台各一）、`test_cancellation_produces_partial_without_findings`（各一） |

> 场景 19 为题目 “至少覆盖” 列表之外额外要求的预算语义，两个 scanner 均独立覆盖。

---

## 10. BE-09 装配要求

`build_scan_stack(...)` 已提供两个准确的注入点（BE-07 的 `assembly.py`），BE-09 只需传入实例：

```python
from app.domain.scanners.technology import DefaultTechnologyDetector
from app.domain.scanners.completeness import CompletenessScanner
from app.domain.scanners.platform import PlatformScanner

stack = build_scan_stack(
    settings=settings,
    clock=clock,
    provider=github_provider,
    snapshot_access=snapshot_access,
    inventory_loader=inventory_loader,
    technology_detector=DefaultTechnologyDetector(),          # ← BE-03
    scanners=[
        CompletenessScanner(),                                # ← BE-03
        PlatformScanner(),                                    # ← BE-03
        PortabilityScanner(),                                 # BE-04
        SecurityScanner(),                                    # BE-04
    ],
    aggregator=aggregator,
    score_engine=score_engine,
    repository_store=repository_store,
    task_store=task_store,
    report_store=report_store,
    finding_store=finding_store,
    report_cache=report_cache,
    ai_advice_store=ai_advice_store,
    ai_advisor=ai_advisor,
    exporters=exporters,
)
```

装配要点：

1. **detector 只实例化一次**（无状态，线程安全）；pipeline 已在 `INDEXING` 阶段同步调用 `detect(inventory, reader)` 并把结果放入 `ScanContext.technology`，scanner 不需要再检测。
2. **scanner 注册**：`scanner_id` 分别为 `completeness`、`platform`；`category` 互不相同；`RuleRegistry.register` 会做 `isinstance(Scanner)` 与类别校验，两者均通过（测试已断言）。
3. **不要设置 `process_factory`**：`ScanContext` 含 `FileReader` 与 `CancellationToken`，不可 pickle；默认线程执行即可，取消通过 `check_budget()` 协作完成。
4. **规则选择**：`RuleConfig.enabled_rules` / `disabled_rules` 可直接写规则 ID（`CMP-001`、`PLT-003`…），scanner 内部过滤；只写 scanner_id 时由 registry 层选择整器。两者互斥（模型已校验）。
5. **预算**：`ScanContext.deadline_monotonic` 由编排层按 `ScanPolicy.timeout_seconds` 计算；本模块不再读取 policy，也不读取被扫描仓库的配置。
6. **覆盖率传递**：`ScannerResult.coverage` 交由 BE-05 `merge_coverage`；任何 `NOT_EVALUATED` 会使报告 `PARTIAL`（BE-05 已实现）。
7. **版本**：`SCANNER_VERSION` / `DETECTOR_VERSION = "1.0.0"`，与 `core/versions.RULE_VERSION=1.0.0` 对齐；BE-03 未修改任何版本常量。
8. **依赖**：仅标准库 + `pydantic`（经公共模型间接使用），无新增第三方依赖、无 Docker/依赖文件改动。
9. **维度适用性**：`ScoreInput.applicability[PLATFORM] = not technology.is_documentation_only`（CONTRACTS §5.3）；**不得**因“没有 Windows 脚本”判定 PLATFORM 不适用。`COMPLETENESS` 恒为 `True`，即使库型项目只有 `NOT_APPLICABLE` 规则。

---

## 11. 已知限制

1. **纯静态启发式**：不执行目标仓库代码、不安装依赖、不运行启动命令（安全要求）。所有“入口/安装/运行”判定基于文本与清单证据。
2. **CMP-006 的扫描面**：只读取清单 + “配置命名”文件（`config/settings/env/app/main/...`）。若环境变量在任意业务模块（如 `services/payment.py`）中读取且 README 未提及，则可能判为 `NOT_APPLICABLE` 而非 FAIL——选择“宁可漏报不误报”。
3. **CMP-004 的多生态合并**：一个项目内同时存在 Python + Node 时，只要有一个可解析清单即视为满足（不会为缺失的第二个生态单独出 Finding）。
4. **`.ps1` 语义**：只要存在即 `FAIL`（以保留“被检测到”的语义），但 PowerShell 7 证据会把严重级降为 `INFO`（扣分为 0）。
5. **库型判定**：依赖清单声明 + `__init__.py` + `src/lib.rs` 三类证据；若 Python 应用只有 `app/__init__.py` 而没有 `main.py`/`scripts`，会被保守地当作库（`CMP-005` NA）。Rust `[[bin]]`、`src/main.rs` 优先于库判定。
6. **平台命令/依赖表是策展清单**：未收录的 Windows 工具或包不会命中（低误报优先，可后续扩充词表）。
7. **文件级平台门控**：`scan_windows_apis` 若发现文件任一位置有 `sys.platform == 'win32'` / `#[cfg(windows)]` / `//go:build windows`，会抑制整个文件的 API 命中（不区分逐行门控）。
8. **源码命令扫描面**：仅扫描“自动化命名”的源码（`main/app/run/start/serve/manage/deploy/tool/...`）；`worker.py` 等文件中拼接的 Windows 命令不会命中，除非其同时是命令表面（脚本/CI/Dockerfile/Makefile）。
9. **截断上限**：项目 40、每项目清单 80、入口读取 40、平台自动化/源码表面 200、`.ps1` 内容读取 60、完整度计划读取 250；平台侧截断会写入 `coverage.limitations`，其余为确定性设计上限。
10. **Shell 语言降级**：存在任何更强语言时，`.sh` 不计入 `languages`（避免把 Python 仓库判为多语言）。
11. **未解析的生态配置**：不识别 nx / turbo / lerna / pnpm workspace 协议语义，Monorepo 仅由目录与清单布局推断；不解析 CI runner 标签（`windows-latest`）。

---

## 12. 真实 AI Coding 错误与修复

| # | 错误（审计中发现） | 影响 | 修复 |
|---|---|---|---|
| 1 | Rust 库（`Cargo.toml` 无 `[lib]`，仅 `src/lib.rs`）被归为 `APPLICATION` | `CMP-005` 对库型项目误报 FAIL（应用型缺失启动入口） | `entrypoints.py` 增加库源码证据 `_LIBRARY_SOURCE_NAMES = {"lib.rs", "src/lib.rs"}` 参与 `library_hint`；新增 `test_rust_library_without_explicit_lib_section`、`test_rust_binary_next_to_library_is_an_application`、`test_rust_library_without_lib_section_is_not_penalised_for_startup` |
| 2 | 平台扫描器对自动化/源码表面数量上限**静默截断**，`coverage.limitations` 无任何说明 | 覆盖率无法解释“哪些工作没有做”，违反限制必须可解释的约束 | `scanner.py` 统计被截断文件数并 `session.note(...)` 写入 `coverage.limitations`；新增 `test_oversized_source_surface_is_declared_as_a_limitation` |

其余为验证性补充（无实现缺陷）：Node 库 CMP-005 NA、PowerShell 唯一入口 MEDIUM、`.ps1` 与 `.sh` 并存降级、`.NET` 多目标 TFM 可选、检测器级清单读取失败。

---

## 13. 最终摘要

```text
agent: BE-03
status: COMPLETED
technology_detector: PASS
completeness_rules: 6
platform_rules: 6
tests_passed: 122
tests_failed: 0
public_contract_modified: false
real_ai_calls: 0
integration_ready: true
```
