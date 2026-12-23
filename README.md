# Sapper：持续渗透研究指挥官

本分支只有 **pentest 工作流**。指挥官通过 tmux 派遣产品情报、威胁建模、黑盒、二进制逆向、源码辅助、独立验证和报告工作者。共享 `.sapper` 目录沿用 sapper-v2 的 JSON 节点、原子写入和文件锁。项目持续待命，直到操作者停止。

黑盒行为是主要证据；有源码时用源码解释路径，无源码时用获准取得的二进制样本逆向。每个逻辑测试用例有语义指纹，每次执行有独立尝试记录，成功、阴性、工具故障和中断都可查询。疑似漏洞由另一名工作者复核，报告区分权限入口、实际影响、严重程度和 L1–L4 证据等级。

## 快速开始

填写 [项目配置示例](examples/pentest/engagement.json)中的资产、版本和测试账号引用。配置文件放在项目账本之外，研究目录配置持久卷。仅使用本地 CLI 时：

```bash
python3 lib/sapper.py --store /tmp/sapper-research/.sapper research init \
  --policy "$PWD/examples/pentest/engagement.json"
python3 lib/sapper.py --store /tmp/sapper-research/.sapper research status
```

启动指挥官镜像：

```bash
docker build -f docker/Dockerfile -t sapper-pentest:latest .
docker run -d --name sapper-pentest \
  --env-file model.env \
  -e SAPPER_POLICY_PATH=/work/engagement.json \
  -v "$PWD/examples/pentest/engagement.json:/work/engagement.json:ro" \
  -v "$PWD/runs:/work/runs" \
  sapper-pentest:latest
```

`model.env` 提供模型服务的 `ANTHROPIC_BASE_URL`、`ANTHROPIC_AUTH_TOKEN` 等变量。操作者应先替换示例目标；示例域名仅用于说明格式。容器直接启动 pentest 指挥官，没有模式切换。工作者由 `worker.sh spawn <asset-id> --role <role> --mission <说明>` 派遣。

运行时会将中文 [AGENTS.md](AGENTS.md) 同时写成指挥官和工作者目录中的 `AGENTS.md`、`CLAUDE.md`。角色提示词见 [templates/pentest](templates/pentest)；机器接口名称和 JSON 字段仍使用原名。

## CLI 与工具

| 接口 | 用途 |
| --- | --- |
| `sapper research` | 产品画像、威胁边界、用例、执行历史、候选、复核、崩溃研判和报告 |
| `sapper graph/fact/intent/done` | 通用事实与工作单的共享 JSON 图 |
| `research run` | 运行工具并记录退出码、超时、输出哈希；证据检查后用 `research assess` 评定 |
| `research diff` | 对照不同身份读取同一合成对象的响应 |
| `research binary/source/crash` | radare2 静态分析、源码搜索、崩溃样本分组 |

单一 [Dockerfile](docker/Dockerfile) 配置 REA CLI、Ghidra、radare2、AFL++、gdb、pwntools、ROPgadget、ropper、one_gadget、QEMU 和常见黑盒工具。镜像还放入按本项目流程整理的 [pwn-chain 技能](skills/pwn-chain/SKILL.md)与 [REA 技能](skills/rea/SKILL.md)。默认构建包含 Ghidra 与 JDK；若只需 REA CLI 和 radare2，可运行 `WITH_GHIDRA=0 docker/build.sh` 构建较小的镜像。两种构建都只有 pentest 流程，REA 不自动注册 MCP，也不包含 IDA。`research binary` 使用 radare2；其他 REA 命令可由 `research run` 记账，Ghidra 中间文件保存在 `/work/runs/rea-checkpoints`。

构建文件合并了重复的 apt/pip 安装，移除了比赛平台、旧提示词和大词库。镜像尚未构建，本轮按要求不运行测试或访问真实目标，因此没有实测体积或运行结论。

## 文档

- [运行手册](docs/PENTEST-RUNBOOK.zh-CN.md)
- [架构与数据契约](docs/PENTEST-RESEARCH-HARNESS.zh-CN.md)
- [架构决定](docs/PENTEST-ARCHITECTURE-DECISION.zh-CN.md)
- [L1–L4 报告口径](report/README.md)

真实目标的授权范围、测试动作和最终验证由项目负责人按当前项目规则掌握。
