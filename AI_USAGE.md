# AI Coding 使用记录

使用 ChatGPT Codex 阅读已有 FastAPI 后端和测试、实现 Web 报告与 TokenHub 适配、补齐运行和更新跟踪说明，并执行本地 Docker、内置浏览器和 Git 验收。应用运行时可选用腾讯云 TokenHub 的 `deepseek-v4.1-flash-1017` 生成接入建议，该模型不参与规则得分。

给 Codex 的任务之一是沿用现有 API 和评分契约，让审阅者只输入公开 GitHub 链接就能得到可核验的体检报告，并验证实际扫描、缓存复用、导出和 AI 建议。

## 一次 AI 提供的判断被实测纠正

Codex 起初把已有的 `make smoke-live` 当成可直接用于真仓验收的命令。原命令在宿主设置了 `REPOLENS_LIVE_GITHUB=1`，却没有把变量传进 Compose 容器。我们运行一次容器读取该变量，得到 `flag-missing`。因此，即使命令返回成功，pytest 也可能把所有真实 GitHub 用例跳过。修复后，`docker compose run` 使用 `-e REPOLENS_LIVE_GITHUB=1` 显式传参，两个公开仓库的端到端用例实际执行并通过。

## 输出如何复核

- 使用现有测试检查 URL 拒绝、归档限制、四类规则、脱敏、评分与 SQLite 持久化。TokenHub 适配用隔离请求验证认证头、JSON 模式及上游错误的脱敏行为。
- 内置浏览器实测 `pallets/itsdangerous`，核对 commit、文件覆盖、风险筛选、单条脱敏证据和同提交缓存。分别请求 JSON 和 Markdown 导出，确认两者都带同一个完整 SHA。
- 通过真实 TokenHub 生成建议，接口返回 `COMPLETED` 和 `simulated=false`，页面列出了 3 条整改建议，规则评分仍为 97 分。
