# rrdp

[English](README.md) | [配置参考](doc/README.zh-CN.md) | [部署与维护](doc/operations.zh-CN.md) | [构建与测试](doc/build.zh-CN.md)

rrdp 是 Linux 上的 IPv4 和 IPv6 双栈策略路由器。它可以按地址、端口、协议、GeoIP 分组和本机套接字身份为新连接选择出口。状态防火墙单独决定是否放行。

两种转发模式共用一个 `rrdp.service`，安装模板默认使用内核 eBPF 转发和自适应 RPS。

| `forwarding` | 报文路径 |
| --- | --- |
| `"dpdk"` | DPDK 26.11 在两个端口间转发符合条件的流量。Linux TAP 接口和 eBPF 处理本机流量、虚拟出口和特殊报文。 |
| `"kernel"` | 挂在 Linux TCX 上的 eBPF 程序负责转发，可选 XDP 或 RPS 分配收包任务。 |

## 快速开始

发行包支持 Linux 6.12 及以上版本，适用于 ARM64 和 x86-64-v3。首次安装后服务默认不自启。

1. 在 [`/etc/rrdp/config.toml`](rrdp.toml) 中设置受管接口、命名出口和分流规则。DPDK 还需要同目录下的 [`ports.toml`](examples/ports.toml)。
2. 选择访问策略。**默认模板允许所有受管接口发起新连接。** [单向防火墙示例](examples/one-way.toml) 限制从示例外网接口发起的新连接。防火墙规则用 `action` 决定放行或丢弃，路由规则用 `output` 选择出口。
3. 运行 `rrdp check /etc/rrdp/config.toml` 校验主配置。[部署指南](doc/operations.zh-CN.md) 说明了网口准备、GeoIP 数据、网络启动顺序和服务启用方法。

[完整样例](examples/rrdp-full.toml) 展示了主配置的所有字段。可选的 IPv4 和 IPv6 中继由[独立服务](doc/operations.zh-CN.md#relays)管理。

运行中的服务支持[在线重载策略或提交完整重启任务](doc/operations.zh-CN.md#changes)。

[MIT 许可证](LICENSE)
