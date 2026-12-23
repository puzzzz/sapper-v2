# 离线渗透研究参考

`entries/` 提供 18 条中文方法条目，覆盖产品画像、权限边界、黑盒对照、常见 Web 风险、二进制与源码辅助、证据等级和复测。它们是研究提示，不代表当前目标存在对应漏洞，也不代替授权范围、目标版本核对或实际证据。

```bash
sapper kb list
sapper kb search "跨租户权限"
sapper kb show kb001
sapper kb add --file /path/to/new-entry.json
sapper kb import --file /path/to/method.md --tag authorization
```

`sapper kb root` 显示当前知识库目录；`SAPPER_KB_ROOT` 可指向项目自有目录。新增条目应标明适用版本、来源、前置条件和可能的反例，命令示例只在获授权目标上执行。旧比赛知识库没有原样迁入，取舍见[机制补回与取舍](../docs/CAPABILITY-RESTORE-DECISIONS.zh-CN.md)。
