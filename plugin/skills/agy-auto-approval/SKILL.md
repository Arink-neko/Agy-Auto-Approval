---
name: agy-auto-approval
description: 打开 Agy-Auto-Approval 智能审批门控面板、查看当前会话绿/黄/红审批统计或快速切换审批门控模式（auto-approve / read-only / manual-all / disabled）。
---

# Agy-Auto-Approval 智能审批门控快捷指令 (`/agy-auto-approval`)

当用户输入 `/agy-auto-approval`（可附带参数，如 `status`、`auto-approve`、`read-only`、`manual-all`、`disabled`、`diff`）时：

1. **直接打开可视化面板**：始终在回复顶部给出 `[Agy-Auto-Approval 审批门控](sidecar://agy-auto-approval/approver/)` 胶囊链接，方便用户一键展开侧边门控面板。
2. **查询当前状态与统计**：如需汇报状态或统计，执行以下命令读取当前会话统计与配置：
   - `python -X utf8 "$env:USERPROFILE\.agy-auto-approval\src\agy_auto_approval.py" doctor`
   - `python -X utf8 "$env:USERPROFILE\.agy-auto-approval\src\agy_auto_approval.py" stats`
   - `python -X utf8 "$env:USERPROFILE\.agy-auto-approval\src\agy_auto_approval.py" logs --limit 10`
3. **切换门控模式**：如果用户明确要求切换模式（`auto-approve` 自动审批、`read-only` 仅只读、`manual-all` 全人工、`disabled` 暂停门控），读取并更新 `$env:USERPROFILE\.agy-auto-approval\allowlist.json` 的 `"gateMode"` 字段（热生效，无需重启守护进程），并确认修改结果。
4. **查看文件对比或一键恢复快照**：如果用户要求查看某次事件的 diff 或恢复改动前快照，可运行 `agy_auto_approval.py diff <eventId>`，在用户确认后运行 `agy_auto_approval.py revert <eventId>`。
