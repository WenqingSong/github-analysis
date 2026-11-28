# AI Coding 使用记录

使用 ChatGPT Codex 阅读已有 FastAPI 后端和测试、实现 Web 报告与 TokenHub 适配、补齐运行和更新跟踪说明，并执行本地 Docker、内置浏览器和 Git 验收。应用运行时可选用腾讯云 TokenHub 的 `deepseek-v4.1-flash-1017` 生成接入建议，该模型不参与规则得分。

给 Codex 的任务之一是沿用现有 API 和评分契约，让审阅者只输入公开 GitHub 链接就能得到可核验的体检报告，并验证实际扫描、缓存复用、导出和 AI 建议。

## 一次 AI 提供的判断被实测纠正

Codex 起初把已有的 `make smoke-live` 当成可直接用于真仓验收的命令。原命令在宿主设置了 `REPOLENS_LIVE_GITHUB=1`，却没有把变量传进 Compose 容器。我们运行一次容器读取该变量，得到 `flag-missing`。因此，即使命令返回成功，pytest 也可能把所有真实 GitHub 用例跳过。修复后，`docker compose run` 使用 `-e REPOLENS_LIVE_GITHUB=1` 显式传参，两个公开仓库的端到端用例实际执行并通过。

## 输出如何复核

- 使用现有测试检查 URL 拒绝、归档限制、四类规则、脱敏、评分与 SQLite 持久化。TokenHub 适配用隔离请求验证认证头、JSON 模式及上游错误的脱敏行为。
- 内置浏览器实测 `pallets/itsdangerous`，核对 commit、文件覆盖、风险筛选、单条脱敏证据和同提交缓存。分别请求 JSON 和 Markdown 导出，确认两者都带同一个完整 SHA。
- 通过真实 TokenHub 生成建议，接口返回 `COMPLETED` 和 `simulated=false`，页面列出了 3 条整改建议，规则评分仍为 97 分。

## 分析工作台重构

参考 Linear 的问题列表与筛选，Vercel Geist 的网格和字体，GitHub 的规则及文件证据，Sentry 的独立问题详情，以及 Raycast 的键盘入口。界面采用 RepoLens 自有布局与组件。

- [Linear 显示选项](https://linear.app/docs/display-options)
- [Vercel Geist 网格](https://vercel.com/geist/grid)
- [GitHub 扫描结果](https://docs.github.com/en/code-security/how-tos/manage-security-alerts/manage-code-scanning-alerts/triage-alerts-in-pull-requests)
- [Sentry 问题详情](https://docs.sentry.io/product/issues/issue-details/)
- [Raycast 快捷键](https://manual.raycast.com/command-aliases-and-hotkeys)

`frontend/src/example-report.json` 由本地真实报告接口提取，包含 `pallets/itsdangerous` 的提交、时间、评分、覆盖和前三项发现。提取时核对了 GitHub 仓库 ID 与完整 SHA。完整报告仍从 API 读取。模拟 AI 的中文界面摘要和固定规则释义由展示层组织，可展开查看提供方原文。
