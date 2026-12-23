# 纯 pentest 分支逐文件改动审查

> **时间点说明：**本页是补回机制前的审查快照，以下“当前分支”“已删除”等表述均指审查时的 `7b536ec`，不代表现时工作区。补回结果、决定不补的理由及仍待验证的边界见[机制取舍记录](CAPABILITY-RESTORE-DECISIONS.zh-CN.md)。

审查对象：`master...7b536ec`，分支 `feat/pentest-research-harness-design`。差异为 **132 个文件、增加 4,959 行、删除 12,728 行**。以下依据 Git 差异和源码静态阅读判断；没有构建镜像、运行测试或访问目标。工作区原有未跟踪的 `translation/` 未纳入差异，也未改动。

## 结论

当前分支已实现单一 pentest 入口，并保留了指挥官、tmux 工作者、直接 `msg`、共享 JSON 事实图、看门狗、侦察兵／士兵／将军层级及临时角色派生。新研究账本、威胁模型、测试去重、独立复核、二进制和源码辅助是有价值的新增能力。

但“原有机制都保留”不成立。原 CLI 的 33 个顶层命令缩为 13 个；其中 `dispatch`、`auto`、`brainstorm-pick`、`recall`、项目级上下文钩子、`view`、离线知识库和跨 tmux 会话的授权通信没有等效替代。原指挥官的限时 `-p` 工作者运行 `sapper auto`，现在只运行一次 `claude -p` 或 `codex exec`。这改变了自动规划、执行、验证、回写事实图的闭环。`docs/PENTEST-ARCHITECTURE-DECISION.zh-CN.md` 所说“不改变……运行逻辑”因而不准确。

### 能力对照

| 机制 | `master` | 当前分支 | 判断 |
| --- | --- | --- | --- |
| 指挥官持续派工、看板、tmux、看门狗 | 有，按比赛时限运行 | 有，无项目总时限 | 保留并适配 |
| 难度分层与衍生角色 | 预研、默认士兵、`--general`；动态任务 | `--tier scout/soldier/general`；`--role` 加 `--mission` | 保留；将军若未配置专用模型会回退到普通模型 |
| 直接通信 | `worker.sh msg`；另有 `peers/send/capture` | `worker.sh msg/peek`，提示与汇报写事实图 | 同一会话内保留；跨会话授权通信和消息日志丢失 |
| 共享历史 | 分层事实图、`recall`、每轮钩子注入 | 分层事实图和测试账本；靠提示词主动读取 | 存储保留，主动召回和自动注入丢失 |
| 自动思考与执行 | `dispatch reason/explore/verify/brainstorm/blindspot`、`auto` | 指挥官 TUI 按军规自行判断；工作者一次 CLI 会话 | 结构化接口及限时自动闭环丢失 |
| 图完整性和可视化 | `validate`、HTML 静态／实时 `view` | 无同等命令；有文本／JSON 看板 | 丢失，尤其损坏节点会影响长任务读取 |
| 离线知识库 | `kb` 增删查导入及 56 条种子 | 全删 | 有用的真实渗透资料一并丢失 |
| 工具镜像 | 常用 Web、数据库、内网、凭据、Pwn 工具 | 增加逆向／模糊测试；删掉多种原工具 | 增益与回退并存，安装结果未验证 |
| 研究证据 | 通用事实／文档 | 用例、逐次尝试、候选、finding、崩溃、覆盖、复测 | 明显增强；仍需核对记录完整性 |

## 应优先处理的回归

1. **恢复自动工作闭环，但保持单一 pentest 模式。** 将原 `reason → explore → verify` 的结构化派工和事实图回写能力适配为授权资产内的有界研究循环；`-p` 可选调用这个循环。`brainstorm`、`blindspot` 应是明确可派的研究任务，不应仅靠指挥官临场记得做。不要恢复比赛计分、题目平台或总截止时间。
2. **恢复历史召回和上下文续接。** `recall` 可在事实／工作单上做相似检索；项目钩子或同等机制在新会话和每轮工作前注入精简状态。当前 `AGENTS.md` 只要求主动读取，不能保证上下文压缩后每轮都做到。`validate` 作为可选只读诊断即可，不设为运行门槛；节点读取宜能跳过损坏项并明确报警。
3. **补回角色提示词中失去的约束。** 七个新模板各只有三行左右；当前实际载入工作者的 `AGENTS.md` 和专业模板缺少旧 `explore.md` 的明确不可信目标内容隔离说明。应补完整的输入、输出、证据、交接、失败回写和提示注入边界，并让临时角色继承共同规则。
4. **保留可用于真实项目的离线能力。** 从 56 条旧 KB 中筛选通用方法和架构经验，更新来源、适用版本和授权限制后迁入 pentest 知识库；纯 flag、平台和比赛计分条目继续删除。恢复数据库、SMB、LDAP、字典等按需工具，镜像体积再独立评估。当前 Dockerfile 未构建，不能声称这些工具已安装或镜像可用。
5. **补齐可审查性和可复现性。** `doc` 的后补／编辑、历史 HTML 视图、Codex 服务商配置示例、原 changelog 历史均值得恢复。`research run` 仅强制保存参数哈希，脱敏可读命令是可选的；`redacted_output=true` 是调用者声明，代码并不执行脱敏。产品画像与威胁模型当前覆盖写入，事件只记数量，旧版本内容无法从账本重建。正式报告应准确说明这些限制。

上述建议以原指挥官／tmux／JSON 架构为边界。若后续认为需要强制网络隔离、独立证据服务或替换调度架构，应先单独讨论；当前 `research http` 的策略只约束该接口，工作者通用 shell 不受其强制管控，设计文档对此已有说明。

## 非 KB 文件逐项判定

表中“保留”表示改动方向合理；“补回”表示应恢复或补足能力；“可删”表示只涉及旧竞赛流程或历史展示；“待验证”表示静态阅读无法证明运行效果。一个文件有多种变化时以主要风险标记。

| 文件 | 改动与判断 |
| --- | --- |
| `.dockerignore` | 扩大排除范围，`docs/`、`report/`、`examples/` 不进镜像。**补回**：镜像内 README 链接因此失效，报告口径文件也不在镜像中。 |
| `AGENTS.md` | 新增中文运行规则。**保留并补强**：补不可信目标内容约束和每轮召回要求。 |
| `BATTLE-REPORT.md` | 删除比赛战报。**可删**，Git 历史仍可查。 |
| `CHANGELOG.md` | 从完整版本历史改为短期改造记录。**补回**旧历史并追加当前记录；旧许可变更和修复背景不应消失。 |
| `README.md` | 改成中文纯 pentest 说明。**保留并修正**“沿用”表述与未实现的等效能力。 |
| `README.zh-CN.md` | 删除旧中文比赛主页；当前 README 已中文。**可删**。 |
| `SKILL.md` | 由约 296 行接口说明缩成 17 行。**补强**，至少覆盖真实恢复、召回和错误处理。 |
| `docker/Dockerfile` | 单镜像，新增 REA、Ghidra、radare2、AFL++、QEMU、Codex；删除数据库客户端、SMB、LDAP、Hydra、SecLists、binwalk、exiftool、steghide、`unicorn` 显式安装等。**补回相关工具并待构建验证**；显式删除不等于最终镜像必然没有传递依赖。 |
| `docker/Dockerfile.commander` | 合并为唯一 Dockerfile。**可删**。 |
| `docker/Dockerfile.tmux` | 旧比赛镜像变体。**可删**。 |
| `docker/ENV.md` | 改为长任务项目和模型路由配置。**保留**；明确普通 shell 不受 HTTP 策略强制约束是正确的。 |
| `docker/build.sh` | 去掉比赛 tar 导出，只构建镜像。**可删旧导出流程**；离线部署需要时可另提供 `docker save`。 |
| `docker/commander/SKILL.md` | 保留派工和七专业角色，加入边界、复核、交接；旧多路线策略被压缩。**保留并补强**结构化策划、盲点审查及自动闭环。 |
| `docker/commander/SPEC.md` | 删除旧 commander 运行规格。**可归档**；新规格应明确原机制保留／替换关系。 |
| `docker/commander/board.py` | 新增合并研究状态、窗口与求助的看板。**保留**；仍是 CLI，看不到原 HTML 图。 |
| `docker/commander/codex-home/config.toml` | 删除 Codex 的 DeepSeek chat 协议服务商示例。**补回配置示例**；当前非默认 `--gw` 依赖用户自行配置。 |
| `docker/commander/entrypoint.sh` | 改为无总截止时间的项目常驻入口、持久 CLI 状态。**保留**，容器重建后的实际恢复未验证。 |
| `docker/commander/model_routes.py` | 新增按网关／层级选模型与 Claude 凭据轮换。**保留待验证**；将军独立模型不是默认保证。 |
| `docker/commander/pane_runtime.py` | 新增独立目录、CLI 会话续跑及限时输出保存。**保留并补回**限时模式原有自动图循环。 |
| `docker/commander/watchdog.sh` | 去掉比赛死线，继续监护；工作者三次失败后留待复核。**保留**：项目长驻不等于每个工作者无限自动重试。 |
| `docker/commander/worker.sh` | 新派工参数与七专业角色、临时角色、`msg/peek/hint/signal`。**保留并补强**：消息无独立持久日志，`-p` 改为单次 CLI 调用。 |
| `docker/entrypoint-tmux.sh` | 旧比赛 TUI 入口。**可删**。 |
| `docker/entrypoint.sh` | 旧比赛镜像入口。**可删**。 |
| `docker/export.sh` | 旧比赛导出脚本。**可删**。 |
| `docker/local-sim.sh` | 旧比赛平台模拟。**可删**；新模式没有同等本地端到端验证工装。 |
| `docker/nuclei.zip` | 旧打包二进制删除，改 apt 包。**待构建验证**版本和可用性。 |
| `docker/tmux-drive.sh` | 旧比赛驱动脚本。**可删**，当前保留 commander 路线。 |
| `docs/PENTEST-ARCHITECTURE-DECISION.zh-CN.md` | 新增方案边界。**修正**“不改变运行逻辑”的断言。 |
| `docs/PENTEST-RESEARCH-HARNESS.zh-CN.md` | 新增数据契约与设计。**保留并校正**对旧自动协作机制的覆盖描述。 |
| `docs/PENTEST-RUNBOOK.zh-CN.md` | 新增操作手册。**保留**，补充能力缺口和失败恢复示例。 |
| `docs/assets/ape-stargazing.jpg` | 旧比赛／女娲展示图片。**可删**，非运行能力。 |
| `docs/assets/banner.jpg` | 同上。**可删**。 |
| `docs/assets/foundation-three-capabilities.jpg` | 同上；原架构说明随图一并移出当前文档。**可删图片，保留文字说明**。 |
| `docs/assets/runtime-tmux.jpg` | 旧运行截图。**可删**。 |
| `docs/assets/score-curve.jpg` | 比赛计分图。**可删**。 |
| `docs/assets/six-institutions.jpg` | 旧架构展示图。**可删图片，保留能力对照**。 |
| `docs/assets/token-comparison.jpg` | 比赛 token 统计图。**可删**。 |
| `docs/events-2026-10-17.md` | 比赛事件记录。**可删**，Git 历史可查。 |
| `examples/README.md` | 旧调试与 CTF 演示改为新例索引。**保留**，旧通用调试示例已不属于纯 pentest。 |
| `examples/pentest/case.json` | 新增黑盒用例与分数示例。**保留**。 |
| `examples/pentest/engagement.json` | 新增项目范围示例。**保留**，示例未配置时间窗口是有意选择。 |
| `examples/pentest/profile.json` | 新增画像示例。**保留**。 |
| `examples/pentest/threat.json` | 新增权限边界示例。**保留**。 |
| `install.sh` | 只安装 CLI，移除项目级 setup 技能与钩子安装。**补回项目级 pentest 初始化／上下文续接**；不必恢复通用调试模式。 |
| `lib/_settings_patch.py` | 删除项目级 Claude 钩子配置补丁器。**补回或提供同等可靠配置方式**。 |
| `lib/arena.py` | 删除比赛平台 API。**可删**。 |
| `lib/kb.py` | 删除离线知识库的增删查导入。**补回**通用检索能力，筛选内容见下表。 |
| `lib/research.py` | 新增画像、威胁模型、用例指纹、尝试租约、证据、候选、复核、覆盖、复测和报告。**保留并补强**：画像／威胁模型应保留历史版本；独立复核目前主要靠不同 `worker` 字符串和证据引用。 |
| `lib/research_binary.py` | 新增样本哈希核对和 radare2 入口。**保留待镜像验证**。 |
| `lib/research_crash.py` | 新增崩溃分组与研判历史。**保留**，单个崩溃不会自动变 finding。 |
| `lib/research_diff.py` | 新增响应对照。**保留**，仍需人工核对身份与预期权限。 |
| `lib/research_http.py` | 新增单请求范围、地址固定、速率与尝试记录。**保留但限定宣传口径**：仅该接口受这些规则约束。 |
| `lib/research_source.py` | 新增聚焦源码搜索和修订记录。**保留**，是辅助搜索而非完整审计器。 |
| `lib/research_tools.py` | 新增通用 argv 执行与哈希记录。**保留并补强**可复现的脱敏命令记录及输出脱敏；退出非零归入工具错误。 |
| `lib/sapper-hook.py` | 删除 SessionStart／UserPromptSubmit 事实图注入。**补回** pentest 项目上下文自动接续。 |
| `lib/sapper.py` | 5076 行差异，大幅重写；事实／工作单基本 CRUD 保留，`dispatch/auto/recall/validate/view/doc` 编辑等消失。**需逐能力补回**，不宜概称兼容。 |
| `lib/view_template.html` | 删除静态及实时 HTML 事实图。**建议补回只读可视化**；现有看板不等价。 |
| `report/README.md` | 新增用户指定的 L1–L4、权限入口定义。**保留**。 |
| `skill/SKILL.md` | 删除旧 `/sapper-setup` 项目技能。**补回 pentest 项目级版本**，无需恢复竞赛接口。 |
| `skills/pwn-chain/SKILL.md` | 新增 18 行本项目适配摘要。**保留但澄清**：不是上游完整技能，也未复制脚本。 |
| `skills/rea/SKILL.md` | 新增 12 行 REA 摘要。**保留但澄清**：镜像尝试安装 CLI；MCP 与其他引擎未配置。 |
| `templates/blindspot.md` | 删除结构化盲点审查。**补回 pentest 版本**。 |
| `templates/brainstorm.md` | 删除结构化多路线策划。**补回 pentest 版本**。 |
| `templates/command.md` | 旧比赛全局指挥模板删除。**可删**；当前 TUI 指挥官仍需明确的多路线决策规则。 |
| `templates/explore.md` | 删除执行模板及目标内容不可信约束。**补回共同工作者规则**。 |
| `templates/reason.md` | 删除机器可解析的下一步推理模板。**补回 pentest 版本**。 |
| `templates/verify.md` | 删除结构化验证模板。**补回 pentest 版本**。 |
| `templates/pentest/binary.md` | 新增二进制角色简版。**保留并扩写**样本、可控性与交接规范。 |
| `templates/pentest/blackbox.md` | 新增黑盒角色简版。**保留并扩写**权限对照、失败回写和不可信响应处理。 |
| `templates/pentest/recon.md` | 新增情报角色简版。**保留并扩写**来源、版本和不确定性处理。 |
| `templates/pentest/report.md` | 新增报告角色简版。**保留并扩写**来源引用和反证复核。 |
| `templates/pentest/source.md` | 新增源码角色简版。**保留并扩写**可达性和敏感数据处理。 |
| `templates/pentest/threat.md` | 新增威胁建模角色简版。**保留并扩写**同级与跨租户边界。 |
| `templates/pentest/verify.md` | 新增独立验证角色简版。**保留并扩写**反例、独立性和最后一跳证明。 |
| `tests/test_research.py` | 新研究账本测试文件。**保留**；本次没有执行。 |
| `tests/test_sapper.py` | 原图、钩子、视图、通信等回归覆盖整文件删除。**补回与仍保留机制对应的覆盖**；本次不执行。 |

## 56 条旧 KB 逐项判定

这里“迁移”指保留为带来源／适用版本的**研究参考**，不能把旧 CVE 或 payload 当作当前目标的事实；“归档”指不放入自动推荐知识库。56 个文件目前均已删除。

| 文件 | 内容 | 判定 |
| --- | --- | --- |
| `kb001.json` | Web 信息收集 | 迁移 |
| `kb002.json` | SQL 注入 | 迁移 |
| `kb003.json` | 文件上传 | 迁移 |
| `kb004.json` | SSTI | 迁移 |
| `kb005.json` | PHP 反序列化 | 迁移 |
| `kb006.json` | SSRF | 迁移 |
| `kb007.json` | 命令注入与 RCE | 迁移 |
| `kb008.json` | XXE | 迁移 |
| `kb009.json` | JWT | 迁移 |
| `kb010.json` | 默认凭据 | 迁移，限定授权账号和测试强度 |
| `kb011.json` | 凭据复用 | 迁移，限定资产和身份 |
| `kb012.json` | Linux 提权 | 迁移 |
| `kb013.json` | Windows 提权 | 迁移 |
| `kb014.json` | 容器／K8s 逃逸 | 迁移 |
| `kb015.json` | 内网横向与代理 | 迁移，核对范围 |
| `kb016.json` | Web CVE 速查 | 迁移，重新核对版本与来源 |
| `kb017.json` | Git 泄露 | 迁移 |
| `kb018.json` | 数据库后利用 | 迁移 |
| `kb019.json` | flag 藏点 | 删除合理 |
| `kb020.json` | 比赛策略 | 删除合理 |
| `kb021.json` | 冠军架构经验 | 迁移架构经验，去比赛策略 |
| `kb022.json` | 上下文管理 | 迁移 |
| `kb023.json` | 停损机制 | 迁移为单项研究复盘，不设项目总停机 |
| `kb024.json` | 成本、并发与模型选择 | 迁移 |
| `kb025.json` | 平台 API 流程 | 删除合理 |
| `kb026.json` | 多智能体社交博弈 | 归档，按需要提炼通信经验 |
| `kb027.json` | Agent 架构模式 | 迁移 |
| `kb028.json` | 执行环境工具链 | 迁移并更新 |
| `kb029.json` | AI 基础设施攻击面 | 迁移，核对版本 |
| `kb030.json` | 云安全 | 迁移，核对范围 |
| `kb031.json` | 按产品 CVE 速查 | 迁移，核对版本与来源 |
| `kb032.json` | shell 与交互 | 迁移，按权限影响选用 |
| `kb033.json` | 隧道与代理 | 迁移，核对范围 |
| `kb034.json` | 字典位置 | 迁移，限定测试强度 |
| `kb035.json` | Windows 域 | 迁移，去比赛口径 |
| `kb036.json` | 协议弱配置 | 迁移 |
| `kb037.json` | 逻辑漏洞与越权 | 迁移，优先级高 |
| `kb038.json` | 请求头与来源绕过 | 迁移 |
| `kb039.json` | Cookie／Session | 迁移 |
| `kb040.json` | 隐写杂项 | 归档，通常不属于真实渗透主线 |
| `kb041.json` | 比赛 Crypto 套路 | 归档，需另写真实产品密码学审查材料 |
| `kb042.json` | Pwn 二进制 | 迁移，和新逆向流程整合 |
| `kb043.json` | 爆破与验证码 | 迁移为受限参考，按项目规则控制 |
| `kb044.json` | 靶机应急与反制侦察 | 迁移，去比赛环境假设 |
| `kb045.json` | JS 沙箱逃逸 | 迁移，核对产品版本 |
| `kb046.json` | ComfyUI 漏洞链 | 迁移，核对产品版本 |
| `kb047.json` | initcode／代码注入靶机 | 归档，只有对应产品再提取 |
| `kb048.json` | LDAP | 迁移 |
| `kb049.json` | 多 flag 穷举 | 删除合理 |
| `kb050.json` | 中间件 RCE | 迁移，核对版本与来源 |
| `kb051.json` | 反序列化 | 迁移 |
| `kb052.json` | 版本指纹 | 迁移，优先级高 |
| `kb053.json` | nuclei 方法 | 迁移，补版本与误报核查 |
| `kb054.json` | 比赛高频 CVE | 迁移可用部分，去比赛排序 |
| `kb055.json` | 可直接粘贴 payload | 归档，不应作为未经核对的默认动作 |
| `kb056.json` | 无出网 RCE 后利用 | 迁移技术思路，去靶机假设 |

## 改动建议的边界

先以当前分支的单一 pentest 指挥官、tmux 和 JSON 账本为基线补缺口。自动闭环、召回、视图、KB、工具集属于原能力恢复或当前机制补强，不要求新服务或重构底座。产品画像、威胁模型和证据存储的版本化也可留在现有目录布局中。完成设计评审前，不应直接改动指挥官派工、看门狗恢复或测试执行路径。
