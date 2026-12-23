---
name: rea
description: 对已获准的二进制、安装包和流量记录使用 REA CLI 做离线逆向，保留样本版本与证据。
---

# REA 离线逆向

先确定研究问题、获准样本路径与 SHA-256，关联 `research case`。镜像配置 `rea` CLI；通过 `research run` 调用具体的 REA 子命令，保存参数摘要、退出码、输出哈希和必要的脱敏证据。默认构建配置 Ghidra/JDK，精简构建不包含它；实际调用前核对当前镜像里的引擎状态。IDA 等其他反编译引擎需另行提供。现有 `research binary` 的 radare2 静态分析可作为原生 ELF 的基础路径。

区分样本静态证据、记录文件和真实目标行为。反编译结果只能给出代码假设，权限跨越和线上最后一跳要由黑盒实验确认。不要把样本中的令牌或业务数据复制进共享账本。

REA 说明：[官方项目](https://github.com/morluto/rea)及其 `reverse-engineer-anything` 技能。镜像提供 CLI，未自动注册 MCP 服务。
