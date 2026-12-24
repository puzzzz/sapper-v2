# 指挥官容器配置

镜像入口固定为持续 pentest 指挥官。使用 `docker/build.sh` 或仓库根目录的 `docker build -f docker/Dockerfile -t sapper-pentest:latest .` 构建。

| 变量 | 作用 |
| --- | --- |
| `SAPPER_POLICY_PATH` | 必填，项目配置 JSON 在容器内的绝对路径 |
| `ANTHROPIC_BASE_URL`、`ANTHROPIC_AUTH_TOKEN` | 模型服务地址和凭据，按所用 Claude CLI 服务填写 |
| `SAPPER_MODEL` | 指挥官和工作者模型，默认 `sonnet` |
| `SAPPER_MODEL_SCOUT`、`SAPPER_MODEL_SOLDIER`、`SAPPER_MODEL_GENERAL` | Claude 工作者按难度选择的默认模型；可由单次 `--model` 覆盖 |
| `SAPPER_ENGINE` | 工作者默认引擎，`claude` 或 `codex`；指挥官仍使用 Claude |
| `SAPPER_CODEX_MODEL`、`SAPPER_CODEX_MODEL_SCOUT/SOLDIER/GENERAL` | Codex 默认模型；不设置时使用 Codex 自身配置 |
| `SAPPER_GATEWAY` | Claude 默认网关名，默认 `default`；单次可用 `--gw` 覆盖 |
| `SAPPER_KEY_POOL_FILE` 或 `SAPPER_KEY_POOL` | 可选的 JSON 凭据池文件或 JSON 字符串；同名网关的凭据在明确的 CLI 配额/鉴权退出后轮换 |
| `SAPPER_WORKER_RESTARTS` | TUI 工作者异常退出的自动续跑次数，默认 3 |
| `SAPPER_STALL_SECONDS` | 看板提示可能停滞的静默秒数，默认 600；不自动停止工作者 |
| `CLAUDE_CONFIG_DIR`、`CODEX_HOME` | CLI 会话与认证配置目录；默认放在当前项目 `/work/runs/<engagement-id>/cli-state` 下 |
| `SAPPER_ROOT` | 持久研究目录，默认 `/work/runs` |
| `SAPPER_MAX_WORKERS` | 并发工作者上限，默认 8 |
| `SAPPER_SESSION` | tmux 会话名，默认 `sapper-cmd` |
| `REA_GHIDRA_CHECKPOINT_DIR` | REA/Ghidra 中间文件目录，默认持久卷内的 `/work/runs/rea-checkpoints` |

给 `/work/runs` 挂持久卷；项目账本位于 `/work/runs/<engagement-id>/.sapper`，CLI 会话历史默认位于同项目 `cli-state`，以便容器重建后在原工作目录续跑。若使用 Claude 或 Codex 的账户登录，应在这个持久目录对应的容器环境内完成登录；也可按 CLI 支持的方式提供 API 凭据。项目配置文件应位于账本目录之外。若配置时间窗口，到期后进程仍待命，HTTP 单请求接口暂停；工作者的通用 shell 继续存在，由执行者按项目规则管理实际目标动作。

配置的 `targets` 是必需的目标环境。可选 `inputs.credential_refs` 写 `ENV:变量名` 或 `VAULT:引用`，实际凭据由容器环境或已接入的保险库提供；`VAULT:` 本身只是定位信息，不自动取密。可选源码仓库与业务背景文档须挂载到 `inputs` 写明的容器内绝对路径。EXP 和最终交付目录放在持久卷中；交付目录应位于 `.sapper` 账本之外，便于单独移交和核对哈希。

`worker.sh spawn <资产ID> --tier scout|soldier|general --role <角色>` 默认启动持续 TUI；加 `-p --minutes N` 后成为一次性限时任务，再显式加 `--auto` 则运行仅限该资产的结构化事实图循环。结束时输出保存在工作目录的 `.bounded-output.txt`，不会自动重做。该文件是工作目录内的原始输出，引用到共享账本或报告前应先脱敏。TUI 异常退出会在原目录续跑，超过次数后在看板标为“需人工处理”；核对用例历史后可使用 `worker.sh retry <窗口名>`。工作者完成并交接后创建 `.worker-done`，看门狗不再续跑。`worker.sh board` 显示空闲、退出、角色、模型与未解决求助；`hint` 写入持久提示，`signal HELP|REPORT|RESOLVED` 写入协作事实，直接 `msg` 另写项目 `ai-channel.jsonl`。指挥官和 Claude 工作者的项目级钩子会注入简短账本状态；Codex 工作者通过中文 `AGENTS.md` 和任务文件接续。

可选的 `SAPPER_KEY_POOL_FILE` 示例（凭据由环境变量提供，文件挂载为只读）：

```json
{"keys":[
  {"gateway":"default","base_url":"https://gateway.example/api","token_env":"PRIMARY_TOKEN","models":{"scout":"model-small","general":"model-large"}},
  {"gateway":"default","base_url":"https://reserve.example/api","token_env":"RESERVE_TOKEN","model":"reserve-model"}
]}
```

同一个 `gateway` 下的多个条目构成轮换池；默认 `ANTHROPIC_BASE_URL`/`ANTHROPIC_AUTH_TOKEN` 也算 `default` 的第一项。不同服务商可作为同名池条目，但每项须给出兼容的模型；也可给不同网关名，由指挥官用 `--gw` 明确选择。设置 `DEEPSEEK_API_KEY` 即提供内置 `ds` 网关，默认地址为 `https://api.deepseek.com/anthropic`、模型为 `deepseek-flash`；可分别用 `DEEPSEEK_BASE_URL` 和 `SAPPER_MODEL_DS` 覆盖。Codex 使用自身认证和服务商配置；为 Codex 指定 `--gw <名称>` 时，该名称必须是其配置中已定义的 `model_provider`，并同时指定兼容模型。凭据池自动轮换仅用于 Claude，且只在 CLI 以明确配额或鉴权错误退出时触发；普通目标业务 401 不触发。凭据不写入共享事实图或看板。

Codex 非默认 provider 可在容器的 `$CODEX_HOME/config.toml` 中配置。例如下方 `lab` 仅适用于实际支持 Responses API 的授权模型网关，密钥来自环境变量；用 `worker.sh spawn ... --engine codex --gw lab --model <兼容模型>` 选择它，`-p --auto` 也会传入相同 provider。单独运行图命令时使用 `sapper dispatch reason --asset <资产ID> --engine codex --codex-provider lab --model <兼容模型>`。旧 `wire_api="chat"` 预设不能用于当前 Codex；详见 [Codex 配置参考](https://learn.chatgpt.com/docs/config-file/config-reference)。

```toml
[model_providers.lab]
name = "授权模型网关"
base_url = "https://gateway.example/v1"
env_key = "CODEX_LAB_API_KEY"
wire_api = "responses"
```

镜像配置了 Claude CLI、Codex CLI、`rea` CLI、Ghidra/JDK、radare2、AFL++、gdb、pwntools、ROPgadget、ropper、one_gadget、QEMU、数据库客户端、SMB、LDAP、Hydra、SecLists 等工具，并将本项目的 REA 与 pwn-chain 技能放入 Claude 的技能目录。构建入口只有完整 pentest 镜像；REA MCP 和 IDA 未配置。当前分支未执行镜像构建，安装状态以构建后镜像为准。
