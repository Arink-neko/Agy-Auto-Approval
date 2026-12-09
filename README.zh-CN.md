# Agy-Auto-Approval

<p align="center">
  <strong>Windows 原生 Google Antigravity 智能审批门控插件：六层风险防护 · 同对话模型交叉审查 · 改动前自动快照 Diff 与一键恢复 · 实时 Sidecar 控制面板</strong>
</p>

<p align="center">
  <a href="README.md">English & 中文首页</a>
</p>

---

## 核心特性

- **六层审批门控**：改动前自动快照 → 灾难命令硬拦截 → 剪切/覆盖/原地修改与硬风险转人工 → 只读命令 0ms 秒放行 → 同对话模型独立交叉审查 → 会话级隔离确认学习。
- **改动前快照与一键恢复**：每次文件修改或覆盖前自动留存快照，支持在侧边面板查看行级 Diff 并在误改时一键回滚。
- **实时 Sidecar 可视化面板**：绿/黄/红审批计数与点击筛选、四种门控模式热切换（`auto-approve` / `read-only` / `manual-all` / `disabled`）、规则与黑名单即时管理。
- **斜杠指令 (`/agy-auto-approval`)**：在对话中快速打开门控面板、查询审批日志或切换模式。

## 快速安装

```powershell
git clone https://github.com/Arink-neko/Agy-Auto-Approval.git
cd Agy-Auto-Approval
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

卸载运行 `.\uninstall.ps1`（附加 `-RemoveData` 同时移除本地配置与快照目录）。

## 许可证

[MIT](LICENSE)
