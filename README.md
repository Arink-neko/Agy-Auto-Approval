# Agy-Auto-Approval

<p align="center">
  <strong>Windows-native intelligent approval gate for Google Antigravity — 6-layer risk filtering, same-model cross-review, pre-edit file snapshots with 1-click revert, and a real-time Sidecar control panel.</strong>
</p>

<p align="center">
  <a href="#english">English</a> · <a href="#简体中文">简体中文</a> · <a href="README.zh-CN.md">独立中文文档</a>
</p>

---

<a id="english"></a>

## English

### Overview

**Agy-Auto-Approval** is an intelligent tool-call approval gate plugin for **Google Antigravity** on Windows. It lets you stay in fast/autonomous mode for safe read-only and routine operations while automatically guarding irreversible file edits, deletions, overwrites, credential access, and remote pushes—with full pre-modification snapshots and unified diff recovery.

### 6-Layer Security Architecture

1. **Layer 0 — Pre-Modification Snapshot Capture**: Automatically saves snapshots (`~/.agy-auto-approval/snapshots/<eventId>.json`) before files are edited or overwritten, enabling side-by-side Diff inspection and 1-click revert.
2. **Layer 1 — Catastrophic Command Blacklist**: Deterministic `deny` on destructive patterns (`rm -rf`, `format`, `diskpart`, `git reset --hard`, `push --force`, `DROP DATABASE`, etc.).
3. **Layer 2 — Sensitive & Irreversible Operation Gate**: Configurable protection toggles for `cut_move`, `overwrite`, `in_place_edit`, plus hard categories (`deletion`, `credential`, `remote`, `system`, `bulk`) that route to manual confirmation (`force_ask`) or hard block (`deny`).
4. **Layer 3 — Deterministic Read-Only Whitelist**: 0 ms instant auto-allow for verified read-only tools and safe inspection commands.
5. **Layer 4 — Same-Model Independent Reviewer**: Mirrors the active conversation model via a background daemon (`agentapi` or optional OpenAI-compatible provider) to cross-review ambiguous operations with context isolation.
6. **Layer 5 — Session-Isolated Learning & Circuit Breaker**: Remembers approved edits within the current conversation (configurable file/directory thresholds, automatically reset in new sessions; hard risk categories are never auto-learned).

### Key Features

- **Real-Time Sidecar UI Panel**: Live allow/ask/deny counters, filterable approval timeline, mode switcher (`auto-approve` / `read-only` / `manual-all` / `disabled`), rule editor, and interactive Diff & Revert modal.
- **Slash Skill (`/agy-auto-approval`)**: Quickly open the panel, query session stats, switch gate modes, inspect diffs, or revert snapshots directly from chat.
- **Zero-Config Windows Install**: Runs directly on Python 3.10+ (no compiler required), with an optional native C launcher (`core/launcher.c`) when `gcc` is available.

### Quick Start (Windows)

**Prerequisites**: Windows 10/11, Google Antigravity, Python 3.10+, and Node.js 18+ (for the Sidecar panel).

```powershell
git clone https://github.com/Arink-neko/Agy-Auto-Approval.git
cd Agy-Auto-Approval
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

Optional flags:
- Compile the lightweight native `.exe` launcher (requires `gcc` in `PATH`): `.\install.ps1 -CompileLauncher`
- Specify a custom Python interpreter: `.\install.ps1 -PythonExe "C:\Path\To\python.exe"`
- Uninstall: `.\uninstall.ps1` (pass `-RemoveData` to also remove `~/.agy-auto-approval`)

After installation, restart Antigravity or reload plugins, then type `/agy-auto-approval` in chat or open the **Agy-Auto-Approval** panel from the sidebar.

### Configuration

Runtime files live in `~/.agy-auto-approval/` (customizable via `AGY_AUTO_APPROVAL_HOME`):

- `allowlist.json`: Gate mode, protection switches (`protectCutMove`, `protectOverwrite`, `protectInPlaceEdit`), `denyKeywords`, `hardCategories`, `trustedPlugins`, and session learning thresholds (hot-reloaded immediately from the Sidecar UI).
- `config.toml`: Independent reviewer provider (`agentapi` by default, or `openai` with `AGY_AUTO_APPROVAL_API_KEY` env var), timeout, and context budget.

### Repository Structure

```text
Agy-Auto-Approval/
├─ core/
│  ├─ agy_auto_approval.py   # 6-layer approval gate engine & CLI
│  ├─ launcher.c             # Optional native Windows launcher
│  ├─ config.toml            # Default reviewer config template
│  └─ allowlist.json         # Default gate rules template
├─ plugin/
│  ├─ plugin.json            # Antigravity plugin manifest
│  ├─ hooks.json             # PreToolUse / PostToolUse hook template
│  ├─ rules/AGENTS.md        # Concise Chinese toolSummary convention
│  ├─ skills/agy-auto-approval/SKILL.md
│  └─ sidecars/approver/     # Real-time Web UI sidecar
├─ install.ps1
└─ uninstall.ps1
```

---

<a id="简体中文"></a>

## 简体中文

### 简介

**Agy-Auto-Approval** 是一款面向 Windows 平台 **Google Antigravity** 的原生智能审批门控插件。它通过 6 层风险审查机制，在保证只读与常规开发操作零摩擦自动放行的同时，对删除、剪切、覆盖、源文件原地修改、凭据访问和远程推送等高风险操作提供精细化拦截与人工确认，并自带改动前文件快照、Diff 对比与一键恢复。

### 六层智能审批架构

1. **Layer 0 — 改动前自动快照**：在文件被修改或覆盖前自动备份快照至 `~/.agy-auto-approval/snapshots/`，支持随时打开面板查看行级 Diff 并一键无损恢复。
2. **Layer 1 — 灾难性命令黑名单**：确定性硬拦截（`rm -rf`、`format`、`diskpart`、`git reset --hard`、`push --force`、`DROP DATABASE` 等）。
3. **Layer 2 — 敏感与不可逆操作门控**：提供独立的保护开关（剪切/移动 `cut_move`、直接覆盖 `overwrite`、源文件原地修改 `in_place_edit`）以及硬风险类别（删除、凭据、远程推送、系统配置、批量操作），命中后按策略弹出人工确认（`force_ask`）或硬拦截（`deny`）。
4. **Layer 3 — 确定性只读白名单**：纯只读工具与安全检查命令 0ms 秒放行。
5. **Layer 4 — 同对话模型独立交叉审查**：后台守护进程自动镜像当前对话模型（默认走 `agentapi`，也支持切换为 OpenAI 兼容接口）对中立/边界操作进行独立审查。
6. **Layer 5 — 严格会话隔离学习与熔断**：在当前对话内记住已批准修改的文件/目录（可调阈值，新对话自动清零重新询问；所有硬风险类别永不自动学习放行）。

### 核心亮点

- **实时可视化 Sidecar 面板**：顶部常驻绿/黄/红（自动放行 / 请求人工 / 直接拒绝）实时统计与筛选，一键切换四种门控模式（`auto-approve` 自动审批 / `read-only` 仅只读 / `manual-all` 全人工 / `disabled` 暂停门控），支持可视化增删黑名单关键词、查看 Diff 与一键恢复快照。
- **快捷斜杠技能 (`/agy-auto-approval`)**：在对话中输入 `/agy-auto-approval` 即可一键呼出侧边面板、查看会话统计或快速切换门控模式。
- **零编译门槛一键安装**：直接运行在 Python 3.10+ 上即可生效，如有 `gcc` 也支持可选编译轻量化原生 `.exe` 启动器。

### 快速安装（Windows）

**环境要求**：Windows 10/11、Google Antigravity、Python 3.10+、Node.js 18+。

```powershell
git clone https://github.com/Arink-neko/Agy-Auto-Approval.git
cd Agy-Auto-Approval
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

可选参数：
- 编译原生 `.exe` 启动器（需本机 `PATH` 中有 `gcc`）：`.\install.ps1 -CompileLauncher`
- 指定特定 Python 解释器：`.\install.ps1 -PythonExe "C:\Path\To\python.exe"`
- 卸载：`.\uninstall.ps1`（附加 `-RemoveData` 可同时清理 `~/.agy-auto-approval` 数据目录）

安装后重启 Antigravity 或重载插件，在对话中输入 `/agy-auto-approval` 或从侧边栏打开 **Agy-Auto-Approval 审批门控** 面板即可使用。建议在 Antigravity 输入框右下角保持极速模式，交由本插件统一分级把关。

### 配置说明

所有运行期配置与日志存放在 `~/.agy-auto-approval/`（可通过环境变量 `AGY_AUTO_APPROVAL_HOME` 自定义）：

- `allowlist.json`：门控模式、三类保护开关、危险关键词黑名单、可信插件白名单与会话学习阈值，在面板内修改后热生效，无需重启。
- `config.toml`：独立审查后端配置（默认 `agentapi` 同模型镜像；如需改用 OpenAI 兼容接口，可通过环境变量 `AGY_AUTO_APPROVAL_API_KEY` 提供密钥，避免明文写入仓库）。

## License

[MIT](LICENSE)
