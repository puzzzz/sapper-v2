---
name: sapper-pentest
description: 使用 Sapper 指挥官、tmux 工作者和持久 JSON 账本进行长期授权渗透研究。
license: MIT
---

# Sapper 渗透研究

进入项目后先运行 `sapper research status`，读取交接文件、产品画像、威胁模型和已执行用例。根据权限边界派黑盒实验；二进制和源码分析用于解释或寻找可验证路径。每次目标动作前查询用例历史，记录版本、主体、入口、前置凭据和预期拒绝。所有成功、阴性、故障和中断都写入账本。

疑似漏洞说明原权限、新增能力和最后一跳。另一名工作者独立复核，再生成 finding。L1–L4 衡量证据进度，严重程度另评。没有新任务时保持待命，保留交接，不重复执行相同实验。

命令和 JSON 格式见 [运行手册](docs/PENTEST-RUNBOOK.zh-CN.md)。二进制研究可按需读取 [REA](skills/rea/SKILL.md) 和 [pwn-chain](skills/pwn-chain/SKILL.md) 技能。
