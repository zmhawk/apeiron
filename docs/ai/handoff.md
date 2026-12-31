# 当前交接快照

- updated: 2026-12-31T04:53:59+00:00
- updated_by: codex/gpt-6.2-sol

## 当前目标
维持正确、可复现的高性能双端受控传输；独立维护仓库项目记忆，部署记录不混入源码文档。

## 已完成
- `9a8971ac`：ACL 表显示既有备注（空值显示破折号、长文截断并可查看），搜索提示包含备注；API、权限与 schema 不变。
- 源码基线 `1b39e482`：注册挑战无状态化、待审批来源/总额/过期策略、审批指纹绑定；H2 共享 TCP 流 admission。
- `1cb7aaf5`：P-384+ML-KEM-1024；ML-DSA-87、SHA-512 RPK 身份。
- `6e8b85f9`：反向 TCP；`7635cd64`：macOS PF UDP 修正；`303f4f09`：移除 EasyTier 集成。
- `ae5464cb`：内存历史页过期回收；`adac1ce7`：README 当前项目定位整理。

## 验证状态
- ACL 备注：Vue build、Go race、独立浏览器测试通过；覆盖显示、空值、转义、搜索、编辑持久化、移动横向滚动与权限字段保持。未部署。
- 12-31 修复的 Mac core/example、Linux ARM example、Go race、Vue build、真实隔离 ACL/UDP/反向 TCP 回归已通过（前次验收）。
- 同一双核拓扑的短时千兆 A/B：clean 953.47→953.53 Mbps，harsh 783.74→788.57 Mbps，数据严格匹配；不替代 README 长时基准。
- [CI run 52871860806](https://github.com/zmhawk/apeiron/actions/runs/52871860806) 成功，Linux/macOS amd64/arm64；未由该构建发布 Release。
- 当前文档初始化不修改业务代码、不重新运行协议基准。生产版本与部署验收由相应运维项目维护。

## 下一步
- 安全修复发布/部署按单独授权及实际目标环境核验。
- 以后以此快照替换记录当前任务与验证，架构、手册与 ADR 只在对应长期事实改变时更新。
- 实验分支保持隔离；标准 TCP 兼容、SSD、不可撤销 SACK 等不冒充 main 默认。
