# 项目配置示例

`examples/pentest/` 展示项目目标、产品画像、威胁模型和逻辑测试用例的 JSON 格式。先把 `engagement.json` 的示例资产替换为当前项目，再按 [运行手册](../docs/PENTEST-RUNBOOK.zh-CN.md) 初始化 `.sapper` 账本。示例文件不包含可用凭据，也不会自动发送目标请求。

目标环境是必需输入；可在 `engagement.json` 的 `inputs` 中按需增加凭据**引用**、运行环境内已挂载的源码仓库路径和业务背景。最终 EXP 由实际研究工作者根据已确认漏洞编写并重复验证，示例目录不预置通用利用脚本。
