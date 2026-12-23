---
name: sapper-pentest
description: 使用 Sapper 指挥官、tmux 工作者和持久 JSON 账本进行长期授权渗透研究。
license: MIT
---

# Sapper 渗透研究

进入项目后先运行 `sapper research status`，读取交接文件、产品画像、威胁模型和已执行用例。根据权限边界派黑盒实验；二进制和源码分析用于解释或寻找可验证路径。每次目标动作前查询用例历史，记录版本、主体、入口、前置凭据和预期拒绝。所有成功、阴性、故障和中断都写入账本。

疑似漏洞说明原权限、新增能力和最后一跳。另一名工作者独立复核，再生成 finding。L1–L4 衡量证据进度，严重程度另评。没有新任务时保持待命，保留交接，不重复执行相同实验。

命令和 JSON 格式见 [运行手册](docs/PENTEST-RUNBOOK.zh-CN.md)。二进制研究可按需读取 [REA](skills/rea/SKILL.md) 和 [pwn-chain](skills/pwn-chain/SKILL.md) 技能。

七种专业角色是常用模板。指挥官按难度另选侦察兵、士兵或将军；策划、盲点审查、联络等阶段性任务可由指挥官处理，或按需通过 `/opt/sapper/docker/commander/worker.sh spawn <资产ID> --tier soldier|general --role <新代号> --mission <任务说明>` 派出临时角色。任务说明写明职责和交付物，仍使用同一事实图与项目边界。

侦察和将军的独立子任务可加 `-p --minutes N` 设置执行时限；默认 TUI 工作者异常退出时在独立工作目录续跑，限时任务中断不自动重做。指挥官看板显示工作者状态、静默时间和未解决求助；用 `worker.sh hint`、`worker.sh signal HELP|REPORT|RESOLVED` 保留交接信息。具体派工、模型路由与人工重试规则见运行手册。
