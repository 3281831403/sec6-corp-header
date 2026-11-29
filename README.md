sec6-corp-header
================

图片与字体 CDN 打开 CORP 后，跨源嵌入时好时坏。实现须满足：头名大小写不敏感，策略值去空白折小写；取值只许 same-origin、same-site、cross-origin，未知记 policy-invalid 并使策略失效；同名策略头重复记 policy-duplicate 并使策略失效，强制模式失效即拒绝加载，报告模式只报告不拦截，只给报告头时违规仅进码列表；两头并存记 policy-conflict，以强制头为准并照其出码；cross-origin 放行全部关系，same-site 只放同源与同站，same-origin 只放同源，被拒另记 corp-blocked；无策略头即不设策略，一律放行且不产码。错误码去重排序，汇总分别统计放行、拦截与仅报告数，非映射条目、非法关系取值报错。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |