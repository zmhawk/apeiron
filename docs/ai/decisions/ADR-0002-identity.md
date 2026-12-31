# ADR-0002：严格混合后量子身份认证

Status: accepted

## Context
长连接下可接受较大的握手成本；不希望因向后兼容隐式降低身份认证与密钥交换强度。

## Decision
Tunnel 的 TLS 1.3 使用 SecP384r1MLKEM1024 与 ML-DSA-87 双向 Raw Public Key 认证，SHA-512 公钥指纹校验。控制面注册及配置签名使用 ML-DSA-87。
不接受旧指纹算法或不满足要求的密钥交换组。

## Consequences
更新身份体系须明确协调两端；保持私钥在节点本地，配置签名与节点 ACL 分别验证。长连接实收与握手延迟分别测量。
参考提交 `7caa1789`、`21b32dcf`、`1cb7aaf5`。

— by codex/gpt-6.2-sol · 2026-12-31
