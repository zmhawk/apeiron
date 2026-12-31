# ADR-0001：双端受控的传输与默认恢复

Status: accepted

## Context
高 RTT、随机丢包及带宽变化下的有效吞吐和长尾停顿是核心问题；两端由同一协议栈控制。

## Decision
main 采用传统 SACK、Smart Brutal 自动探速、纯内存与仅重传 FEC。可选冗余不延迟普通重传；FEC 目标成功率 99.99% 是规划目标而非保证。
标准 TCP 兼容、不可撤销 SACK、SSD cache 留在实验路径，不将旧实验当作主线默认。

## Consequences
协议不承诺标准对端兼容。性能结果需匹配真实生产配置、区分裸栈和隧道、验证完整数据。证据见项目 README、基准目录与当前源码。

— by codex/gpt-6.2-sol · 2026-12-31
