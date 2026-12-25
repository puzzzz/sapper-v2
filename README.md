# Sapper：持续渗透研究指挥官

**输入：**必须提供授权目标环境；测试凭据引用、代码仓库和业务背景可选。**最终输出：**当前测试范围和目标版本中，实际复现并独立确认的最高已验证危害报告，以及同一脚本重复成功、带使用条件和证据的 EXP 文件。证据不足时保留阶段报告，不把推测当作最终漏洞。

本分支只有 **pentest 工作流**。指挥官通过 tmux 派遣工作者：按任务难度选侦察兵、士兵或将军，按内容选产品情报、威胁建模、黑盒、二进制逆向、源码辅助、独立验证或报告等七类专业分工；策划、盲点审查和联络等任务可按场景派生临时角色。共享 `.sapper` 目录沿用 sapper-v2 的 JSON 节点、原子写入和文件锁。项目持续待命，直到操作者停止。可选的 `dispatch` 与 `auto` 为单个授权资产执行有界的“规划、研究、图验证、交接”循环，仍由指挥官负责全局派工。

黑盒行为是主要证据；有源码时用源码解释路径，无源码时用获准取得的二进制样本逆向。每个逻辑测试用例有语义指纹，每次执行有独立尝试记录，成功、阴性、工具故障和中断都可查询。疑似漏洞由另一名工作者复核，报告区分权限入口、实际影响、严重程度和 L1–L4 证据等级。

可按需使用 `research coverage/coverages` 记录入口与风险覆盖，用 `research retest/retests` 留存已确认漏洞的逐次复测结论。两类记录只在主动调用新命令时读写，沿用现有 JSON 文件锁账本；原有指挥官看板、派工、报告和目标请求路径不调用它们。

## 快速开始

填写 [项目配置示例](examples/pentest/engagement.json)中的目标资产；测试账号引用可选，实际版本在研究用例中记录。配置文件放在项目账本之外，研究目录配置持久卷。仅使用本地 CLI 时：

```bash
python3 lib/sapper.py --store /tmp/sapper-research/.sapper research init \
  --policy "$PWD/examples/pentest/engagement.json"
python3 lib/sapper.py --store /tmp/sapper-research/.sapper research status
```

需要在当前项目目录启用 CSC 项目级长期记忆时，可安装 CLI 后运行 `sapper setup --policy /path/to/engagement.json --agents`。该命令复用或创建当前目录的 `.sapper`，只修改当前目录的 `.costrict/settings.json` 钩子配置；`sapper teardown` 停用钩子并保留账本。

启动指挥官镜像：

```bash
cp model.env.example model.env
# 编辑 model.env，填入实际网关地址与密钥
docker build -f docker/Dockerfile -t sapper-pentest:latest .
docker run -d --name sapper-pentest \
  --env-file model.env \
  -e SAPPER_POLICY_PATH=/work/engagement.json \
  -v "$PWD/examples/pentest/engagement.json:/work/engagement.json:ro" \
  -v "$PWD/runs:/work/runs" \
  sapper-pentest:latest
```

`model.env` 为 CSC 提供 `OPENAI_BASE_URL`、`OPENAI_API_KEY` 和 `SAPPER_MODEL`；内网模型填写网关识别的原始模型 ID，例如 `deepseek-v4.1-flash-local`。可用 `SAPPER_MODEL_SCOUT`、`SAPPER_MODEL_SOLDIER`、`SAPPER_MODEL_GENERAL` 按层级覆盖。操作者应先替换示例目标；示例域名仅用于说明格式。容器直接启动 CSC pentest 指挥官，没有模式切换。工作者由 `worker.sh spawn <asset-id> --tier <scout|soldier|general> --role <role> --mission <说明>` 派遣，省略层级时为士兵。加 `-p --minutes N` 派一次性限时子任务；再显式加 `--auto` 才运行有界的事实图循环。持续 TUI 异常退出由看门狗在原目录续跑，限时任务不会自动重做。看板显示工作者状态和未解决求助，`hint`、`signal` 将协作信息持久写入事实图，`msg` 另写项目通信日志。Codex 派工默认关闭，只有操作者设置 `SAPPER_ENABLE_CODEX_WORKERS=1` 并配置可用服务后，指挥官才可对单项任务使用 `--engine codex`。网关与凭据池配置见 [容器环境说明](docker/ENV.md)。

运行时会把中文 [AGENTS.md](AGENTS.md) 写入指挥官和工作者目录。角色提示词见 [templates/pentest](templates/pentest)；机器接口名称和 JSON 字段仍使用原名。

## Web 控制台

可选的 [Web 控制台](web/README.md)先保存可复用的模型配置并检查文本与工具调用，再填写任务名称、选择主模型及可选后备模型、粘贴任意格式的任务上下文。模型可按侦察、普通与攻坚任务分层。原文作为环境目标交给指挥官拆解，能识别的 Web 或二进制入口额外关联专用工具；页面显示工作者状态、运行日志、只读事实图和交付包下载。它在宿主机运行，通过现有 Docker 入口与 JSON 账本工作，不改变 tmux 派工逻辑。原文未给出具体目标时，只整理已有资料并记录待补信息。

## CLI 与工具

| 接口 | 用途 |
| --- | --- |
| `sapper research` | 产品画像、威胁边界、用例、执行历史、入口覆盖、漏洞复测、候选、复核、崩溃研判和报告 |
| `sapper status/graph/show/doc/fact/intent/frontier/pick/claim/release/done/hint` | 通用事实、工作单摘要、分层详细文档、原子领取与持久提示的共享 JSON 图；与测试账本的 `research claim` 分开 |
| `research run` | 运行工具并记录退出码、超时、输出哈希；证据检查后用 `research assess` 评定 |
| `research diff` | 对照不同身份读取同一合成对象的响应 |
| `research binary/source/crash` | radare2 静态分析、源码搜索、崩溃样本分组 |
| `research exploit/exploits/deliver` | 登记重复成功的 EXP，导出最高已验证危害的报告、EXP、证据和哈希清单 |
| `sapper dispatch/auto/brainstorm-pick` | 结构化规划、执行、图验证、多方案策划、盲点审查与有界自动研究 |
| `sapper recall/doc/validate/view` | 相似记录召回、详细文档编辑、可选图诊断和只读 HTML 图 |
| `sapper kb` | 离线中文渗透研究方法检索与扩展；条目须按当前目标核实 |

单一 [Dockerfile](docker/Dockerfile) 配置 CSC/Codex CLI、REA CLI、Ghidra/JDK、radare2、AFL++、gdb、pwntools、ROPgadget、ropper、one_gadget、QEMU 和常见黑盒工具。镜像还放入按本项目流程整理的 [pwn-chain 技能](skills/pwn-chain/SKILL.md)与 [REA 技能](skills/rea/SKILL.md)。构建入口只有完整的 pentest 镜像，REA 不自动注册 MCP，也不包含 IDA。`research binary` 使用 radare2；其他 REA 命令可由 `research run` 记账，Ghidra 中间文件保存在 `/work/runs/rea-checkpoints`。

构建文件合并了重复的 apt/pip 安装，移除了比赛平台和旧答题提示词，加入了与渗透研究相关的数据库、内网和逆向工具。离线知识库改为 18 条中文方法条目。完整镜像已在部署宿主机构建；真实目标测试由操作者在任务页提交后执行，镜像构建本身未访问目标。

项目配置的 `inputs` 可填写环境变量或保险库中的凭据引用、容器内已挂载的源码仓库路径、业务背景摘要及文档路径。目标仍由 `targets` 指定；实际凭据不写入配置。经正式 finding 和两次同条件 EXP 验证后，`research deliver --file <交付说明.json> --output <新目录>` 才会生成最终交付目录。

## 文档

- [运行手册](docs/PENTEST-RUNBOOK.zh-CN.md)
- [架构与数据契约](docs/PENTEST-RESEARCH-HARNESS.zh-CN.md)
- [架构决定](docs/PENTEST-ARCHITECTURE-DECISION.zh-CN.md)
- [旧机制补回与不补回的理由](docs/CAPABILITY-RESTORE-DECISIONS.zh-CN.md)
- [长任务机制补强](docs/PENTEST-LONG-TASK-GAPS.zh-CN.md)
- [L1–L4 报告口径](report/README.md)

真实目标的授权范围、测试动作和最终验证由项目负责人按当前项目规则掌握。
