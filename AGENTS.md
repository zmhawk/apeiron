# Apeiron

- 项目定位是双端受控的 Rust 用户态 TCP 协议栈；Tunnel 与 Web UI 是仓库内示例。main 不宣称兼容标准 TCP 对端。
- 正确性优先，先复现成熟 TCP 行为再优化。生产默认路径应直接受益；实验配置、分支和跑分参数不得冒充生产改进。
- 可选重传冗余不得延迟或替代普通重传。关键协议算法改动同时考虑真实实现的 Verus 证明与回归覆盖。
- 性能对照必须同机器、同核数、同拓扑、同种子、同缓存与卸载设置，逐字节验证；区分裸协议、TCP+TLS 和 H2+TLS 实收。不要为数字特调产品。
- 安全边界不能为兼容性隐式降级；端口 ACL、身份验证及资源回收需有负向测试。编译/测试不授权生产部署。
- 仓库是公开项目；不得写入实际部署主机地址、私有业务拓扑、凭据、个人数据或未公开生产事故。Homelab 现场运维记录另行管理。

## Project Memory

本仓库独立维护 `docs/ai/`；按 `$ai-project-memory` 执行锁、署名、预算、原子替换与提交规则。Git 提交是唯一历史账本，不另建变更日志。实质任务结束更新并提交相关记忆；明确文件清单，禁止混入其他任务改动。

- **HOT**：整读本文件、`docs/ai/project-card.md`、`docs/ai/handoff.md`。
- **WARM**：先在 `docs/ai/` 用 `rg` 定位，再定向阅读 `architecture.md`、`runbook.md`、`gotchas.md`、`diagrams/README.md`、对应 `.mmd` 和现行 ADR。
- **COLD**：仅明确追溯时定向读取 `history/`、`reports/`、`screenshots/`、`learning/` 和旧 ADR，交叉核对当前代码。
- 架构、配置、协议状态以当前源码及可复现实验为准；公开 README 讲当前设计，不复述开发历史。
- 对外使用文档维护独立中英两版，GitHub 首页 `README.md` 为英文、`README.zh-CN.md` 为中文；既有子文档路径不迁移，翻译使用 `.en.md` / `.zh-CN.md`。同次变更同步双语正文、互链和数字/命令。原始实验、证明明细及 JSON 数据保持单一来源；`docs/ai/` 仍用中文。
- 维护交接快照不等于生产部署、发布 Release 或推送权限。
