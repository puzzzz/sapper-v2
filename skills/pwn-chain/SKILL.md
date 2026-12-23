---
name: pwn-chain
description: 将已确认的二进制缺陷转化为可复核的本地利用链，并评估目标环境中的真实权限影响。
---

# 二进制漏洞利用链

适用于已经有具体缺陷、崩溃样本或反编译线索的任务。先读取对应 `research case`、`research history`、崩溃分组和目标版本；未知根因的崩溃继续分析，不能直接标成高危。

1. 核对目标二进制 SHA-256、架构、运行环境、输入入口、`libc` 和依赖版本。用 `file`、`readelf`、`checksec`、`research binary` 或 REA 记录保护机制和关键函数。
2. 确认可控输入如何到达缺陷，记录最小复现、栈或堆状态、可控范围与不确定项。动态调试或模糊测试通过 `research run` 记账；每次失败和超时也保留。
3. 根据实际保护机制选择利用思路。可用 `pwntools`、`ROPgadget`、`ropper`、`one_gadget`、`gdb`、`patchelf` 和 QEMU。不要根据一次崩溃推断可执行任意命令。
4. 对照真实目标的权限边界解释影响：原有能力是什么、通过缺陷新增了什么能力、入口是登录前、登录后还是仅本地。需要账号或 SSH 才能触发时，明确写为前置条件。
5. 用 `research crash-triage` 保存研判。通过 `research assess` 评定实验；疑似漏洞交给另一名工作者复核。报告按最后一跳的实际证据标 L1–L4，本地复现单独标记。

利用脚本、输入样本和输出要关联用例与尝试 ID。目标动作由当前项目规则决定；只做必要的影响验证，不为了提高成功率无依据地重复触发。

方法参考：[reverse-skill 的 pwn-chain](https://github.com/zhaoxuya520/reverse-skill/blob/main/skills/pwn-chain/SKILL.md)（MIT）。此处按 sapper 的持续渗透流程整理，没有复制上游脚本或自动安装逻辑。
