# 指挥官容器配置

镜像入口固定为持续 pentest 指挥官。使用 `docker/build.sh` 或仓库根目录的 `docker build -f docker/Dockerfile -t sapper-pentest:latest .` 构建。

| 变量 | 作用 |
| --- | --- |
| `SAPPER_POLICY_PATH` | 必填，项目配置 JSON 在容器内的绝对路径 |
| `ANTHROPIC_BASE_URL`、`ANTHROPIC_AUTH_TOKEN` | 模型服务地址和凭据，按所用 Claude CLI 服务填写 |
| `SAPPER_MODEL` | 指挥官和工作者模型，默认 `sonnet` |
| `SAPPER_ROOT` | 持久研究目录，默认 `/work/runs` |
| `SAPPER_MAX_WORKERS` | 并发工作者上限，默认 8 |
| `SAPPER_SESSION` | tmux 会话名，默认 `sapper-cmd` |
| `REA_GHIDRA_CHECKPOINT_DIR` | REA/Ghidra 中间文件目录，默认持久卷内的 `/work/runs/rea-checkpoints` |

给 `/work/runs` 挂持久卷；项目账本位于 `/work/runs/<engagement-id>/.sapper`。项目配置文件应位于账本目录之外。若配置时间窗口，到期后进程仍待命，HTTP 单请求接口暂停；工作者的通用 shell 继续存在，由执行者按项目规则管理实际目标动作。

默认镜像配置了 `rea` CLI、Ghidra/JDK、radare2、AFL++、gdb、pwntools、ROPgadget、ropper、one_gadget、QEMU 等工具，并将本项目的 REA 与 pwn-chain 技能放入 Claude 的技能目录。`WITH_GHIDRA=0 docker/build.sh` 可省去 Ghidra/JDK，保留同一 pentest 流程。REA MCP 和 IDA 未配置。当前分支未执行镜像构建，安装状态以构建后镜像为准。
