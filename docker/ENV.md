# 指挥官容器配置

镜像入口固定为持续 pentest 指挥官，默认使用 CSC CLI。使用 `docker/build.sh` 或仓库根目录的 `docker build -f docker/Dockerfile -t sapper-pentest:latest .` 构建。

| 变量 | 作用 |
| --- | --- |
| `SAPPER_POLICY_PATH` | 必填，项目配置 JSON 在容器内的绝对路径 |
| `OPENAI_BASE_URL`、`OPENAI_API_KEY` | CSC 的 OpenAI 兼容网关地址和凭据；地址写到 `/v1`，例如 `https://gateway.example/v1` |
| `SAPPER_MODEL` | CSC 指挥官和工作者的模型 ID，未设置时为 `sonnet`；内网模型须填写网关识别的原始名称 |
| `SAPPER_MODEL_SCOUT`、`SAPPER_MODEL_SOLDIER`、`SAPPER_MODEL_GENERAL` | CSC 工作者按难度选择的模型；可由单次 `--model` 覆盖 |
| `SAPPER_ENGINE` | 工作者默认引擎，默认 `csc` |
| `SAPPER_ENABLE_CODEX_WORKERS` | 默认 `0`；操作者配置好 Codex 服务后设为 `1`，才允许 `--engine codex` 派工 |
| `SAPPER_CODEX_MODEL`、`SAPPER_CODEX_MODEL_SCOUT/SOLDIER/GENERAL` | 已开放的 Codex 工作者模型；不设置时使用 Codex 自身配置 |
| `SAPPER_GATEWAY` | CSC 默认网关名，默认 `default`；单次可用 `--gw` 覆盖 |
| `SAPPER_KEY_POOL_FILE` 或 `SAPPER_KEY_POOL` | 可选 JSON 凭据池；同名 CSC 网关的凭据在明确的 CLI 配额或鉴权退出后轮换 |
| `SAPPER_FALLBACK_GATEWAYS` | 可选 JSON 映射，例如 `{"default":["reserve"]}`；主网关同组密钥耗尽后才切到列出的后备网关，后备条目须自带模型 ID |
| `SAPPER_WORKER_RESTARTS` | TUI 工作者异常退出的自动续跑次数，默认 3 |
| `SAPPER_STALL_SECONDS` | 看板同时参考屏幕变化与该工作者最近持久记录的静默秒数，默认 600；不自动停止工作者 |
| `SAPPER_SNAPSHOT_SECONDS` | 看门狗保存 `commander-snapshot.json` 的间隔，默认 300 秒，最小 30 秒；不向目标发请求 |
| `CLAUDE_CONFIG_DIR`、`CODEX_HOME` | CSC 与 Codex 的会话和认证目录；CSC 沿用 `CLAUDE_CONFIG_DIR` 作为目录覆盖变量，默认保存在当前项目的 `cli-state/csc` 与 `cli-state/codex` |
| `SAPPER_ROOT` | 持久研究目录，默认 `/work/runs` |
| `SAPPER_MAX_WORKERS` | 并发工作者上限，默认 8 |
| `SAPPER_SESSION` | tmux 会话名，默认 `sapper-cmd` |
| `REA_GHIDRA_CHECKPOINT_DIR` | REA/Ghidra 中间文件目录，默认 `/work/runs/rea-checkpoints` |
| `SAPPER_KB_ROOT` | 离线知识库目录；Web 项目自动挂载宿主机共享的只读库，供跨任务检索经整理的方法 |

若内网网关的模型 ID 为 `deepseek-v4.1-flash-local`，在私有 `model.env` 中设置 `OPENAI_BASE_URL=https://gateway.example/v1`、`OPENAI_API_KEY=<实际密钥>`、`SAPPER_MODEL=deepseek-v4.1-flash-local`。不要把真实密钥提交到仓库。CSC 会把网关配置作为 OpenAI 模型接入，保留项目钩子、技能和 `AGENTS.md`；有界事实图任务使用 CSC `-p`，持续指挥官和工作者使用交互会话与恢复。操作者已分别验证该内网网关的 Chat Completions 文本、工具调用、流式响应，以及 CSC 对指定模型的两次 `-p` 调用；容器内的完整会话和项目流程仍待操作者验证。

给 `/work/runs` 挂持久卷；项目账本位于 `/work/runs/<engagement-id>/.sapper`，CLI 会话历史默认位于同项目 `cli-state`。如果使用 CSC 或 Codex 的账户登录，应在对应的持久目录环境内登录。项目配置文件放在账本目录之外。若配置时间窗口，到期后进程仍待命，HTTP 单请求接口暂停；工作者的通用 shell 继续存在，由执行者按项目规则管理实际目标动作。

配置的 `targets` 是必需的目标环境。可选 `inputs.credential_refs` 写 `ENV:变量名` 或 `VAULT:引用`；实际凭据由容器环境或已接入的保险库提供，`VAULT:` 本身不自动取密。可选源码仓库与业务背景文档须挂载到 `inputs` 写明的容器内绝对路径。EXP 和最终交付目录放在持久卷中，并位于 `.sapper` 账本之外。

`worker.sh spawn <资产ID> --tier scout|soldier|general --role <角色>` 默认启动持续 CSC TUI；加 `-p --minutes N` 后成为一次性限时任务，再显式加 `--auto` 则运行仅限该资产的结构化事实图循环。原始输出保存在工作目录的 `.bounded-output.txt`，引用到共享账本或报告前应先脱敏。TUI 异常退出在原目录续跑，超过次数后在看板标为“需人工处理”；核对用例历史后可使用 `worker.sh retry <窗口名>`。工作者完成并交接后创建 `.worker-done`，看门狗不再续跑。`worker.sh board` 显示状态、角色、模型与未解决求助；`hint` 和 `signal HELP|REPORT|RESOLVED` 写入持久协作事实，直接 `msg` 另写项目通信日志。镜像给 CSC 与 Codex 配置会话开始和逐轮上下文钩子，并为 CSC 增加压缩前交接提醒；两者都读取中文 `AGENTS.md`。

可选的 `SAPPER_KEY_POOL_FILE` 示例，凭据由环境变量提供，文件可只读挂载：

```json
{"keys":[
  {"gateway":"default","base_url":"https://gateway-a.example/v1","api_key_env":"PRIMARY_KEY","models":{"scout":"model-small","general":"model-large"}},
  {"gateway":"default","base_url":"https://gateway-b.example/v1","api_key_env":"SECOND_KEY","model":"primary-reserve-model"},
  {"gateway":"reserve","base_url":"https://other-family.example/v1","api_key_env":"RESERVE_KEY","model":"reserve-model"}
]}
```

同一 `gateway` 下的多个条目构成 CSC 轮换池；`OPENAI_BASE_URL` 与 `OPENAI_API_KEY` 也算 `default` 的一项。需要跨模型家族后备时，在池中加独立网关条目及其 `model`／`models`，并显式设置 `SAPPER_FALLBACK_GATEWAYS='{"default":["reserve"]}'`。先轮换主网关同组密钥，再按列表选择后备网关；接管后持续使用当前路由，直到后备也发生明确故障或操作者调整配置。单次 `--model` 只覆盖主网关，不带到不同模型家族。内置 `ds` 网关仅在设置 `DEEPSEEK_API_KEY` 后出现，可用 `DEEPSEEK_BASE_URL` 和 `SAPPER_MODEL_DS` 指定地址与模型。凭据池轮换只针对 CSC，且仅在 CLI 明确配额或鉴权失败时触发；目标业务的普通 401 不触发。凭据不写入共享事实图或看板。

Codex 工作者需要操作者先配置可用的服务商，并设置 `SAPPER_ENABLE_CODEX_WORKERS=1`。单次派工用 `--engine codex`，`--gw <名称>` 引用 `$CODEX_HOME/config.toml` 中同名的 `model_provider`。Codex 自定义网关需要 Responses API；仅有 Chat Completions 的网关不能直接用于这条路径。Codex 的 `-p --auto` 会透传服务商设置，单独图命令可用 `sapper dispatch reason --asset <资产ID> --engine codex --codex-provider <名称> --model <模型>`。

镜像配置 CSC CLI、Codex CLI、`rea` CLI、Ghidra/JDK、radare2、AFL++、gdb、pwntools、ROPgadget、ropper、one_gadget、QEMU、数据库客户端、SMB、LDAP、Hydra、SecLists 等工具，并把 REA 与 pwn-chain 技能放入两种 CLI 的技能目录。REA MCP 和 IDA 未配置。完整镜像已在部署宿主机构建，真实目标上的模型会话与测试流程仍由操作者运行和验证。
