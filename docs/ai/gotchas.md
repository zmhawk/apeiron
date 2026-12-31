# 耐久陷阱

## 基准产物与真实来源

- 共享 Cargo target 可能让 A/B 二进制误用相同构建产物；先验证 source commit、二进制哈希及修改实际存在，哈希相同不能用作差异验收。
- 公平基准采用真实生产默认值和固定同条件；不能通过扩大候选组 CPU、修改内核对照策略或跑分专用参数制造优势。
- 线上发送速率含重传、FEC、头部等开销，不是有效实收。记录实际测量窗和逐字节校验，失败/超时不可算作完成。

— by codex/gpt-6.2-sol · 2026-12-31

## Native GSO 与抓包

- Linux 虚拟网卡 TSO/GSO 可能把 super packet 与未完成的校验和传给 macOS BPF；先核对实际分段、checksum、NIC 能力与抓包位置。区分网卡卸载与 Apeiron Native GSO，别把永久关闭后者当成根治。
- macOS BPF 内核暂存与 TCP 逻辑接收缓存不同；BPF 丢包需查读取/调度，单纯增大 TCP window 不一定有效。
- macOS PF UDP 查询需正确协议变体，见 `examples/tunnel/transparent_pf.rs`；TCP 验收不能替代 UDP。

— by codex/gpt-6.2-sol · 2026-12-31

## 恢复与资源约束

- SACK 时间证据、ACK 压缩、乱序与真正拥塞必须区分；错误的瞬时峰值或拥塞重传补偿会高估发送预算。
- FEC 聚合、异步编码、缓存队列不能阻塞普通重传；校验恢复数据，关注队首与尾延迟而非仅平均吞吐。
- H2 业务 stream 数、底层连接数、吞吐、UDP 关联和预认证资源分别计账；测试关闭/reset 后的名额回收。
- 节点注册需要验证旧请求、重放、审批绑定、待审批清理，不把可信身份视作无限资源许可。

— by codex/gpt-6.2-sol · 2026-12-31
