# Apeiron 文档

[English](README.md) · **简体中文**

## 使用

- [项目概览](../README.zh-CN.md)
- [Rust 库接入与配置](../CONFIGURATION.md)
- [Tunnel 配置与调优](../examples/TUNNELS.md)
- [透明 TCP/UDP 访问](../examples/TRANSPARENT.md)
- [集中管理 Web UI](../examples/tunnel/webui/README.md)

## 测试与证据

- [可复现性能基准](../tools/benchmark/README.md)
- [固定速率裸协议对照](benchmarks/fec-send-cohort/README.md)
- [分层自动探速对照](benchmarks/layered-auto/README.md)
- [Native GSO 验收记录](benchmarks/native-gso-default/README.md)
- [历史普通 IP 路由对照](benchmarks/2026-12-26-routed-comparison.md)
- [形式化验证导览及证明明细入口](../verification/README.zh-CN.md)

## 实验工具

- [隔离隧道实验](../examples/TUNNELS-LAB.md)
- [路由与防火墙实验](../examples/TUNNELS-ROUTER.md)
- [Linux 实验发送端导览](../tools/rust-tcp-sender/README.zh-CN.md)与[实验配置](../tools/rust-tcp-sender/lab-configuration.md)
- [重传副本配置](../tools/rust-tcp-sender/retransmission-config.md)
- [SSD 分层存储研究（历史原始记录，英文）](experiments/ssd-cache.md)
- [早期 TCP Brutal 实验记录（中文原文）](../tools/rust-tcp-sender/brutal-lab/README.md)

面向读者的使用指南分别维护中英两版。原始跑分 JSON、历史实验记录与精确证明明细保留单一原文和数据源，形式化验证、实验发送端提供中文导览，不复制证据账本。历史实验不能代表当前产品默认值。
