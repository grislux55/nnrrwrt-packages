# NNRRWrt 用户态与 LuCI 软件包源（`nnrrwrt-packages`）

[English](README.md) | 简体中文

[NNRRWrt](https://github.com/grislux55/nnrrwrt) 的用户态守护进程、命令行工具与 LuCI 应用软件包源。

## 软件包一览

| 软件包 | 说明 |
| --- | --- |
| `luci-app-nnrrwrt-dashboard` | 光猫网关实时总览仪表盘，展示端口、光强、流量、硬件加速与温控状态 |
| `luci-app-nnrrwrt-advanced` | 统一管理硬件流卸载、自适应中断合并、TCP 拥塞控制、软硬件 QoS、终端限速与系统温控的 LuCI 应用 |
| `airoha-pond` | 面向 PON 线路管理的 Rust OMCI / OAM 协议守护进程 |
| `airoha-ponctl` | PON 线路控制与光模块诊断命令行工具 |
| `airoha-pon-debug` | PON 状态快照与诊断信息采集工具 |
| `luci-app-pon` | PON 配置、板级身份编辑与关键分区只读备份 LuCI 应用 |
| `airoha-tr069-fake` | 双栈隔离态 TR-069（CWMP）虚拟沙盒守护进程 |
| `luci-app-tr069-fake` | TR-069 虚拟沙盒配置与脱敏审计日志 LuCI 应用 |
| `luci-app-iptv` | IPTV 专口桥接隔离配置 LuCI 应用 |

## Feed 接入

```text
src-git nnrrwrt_packages https://github.com/grislux55/nnrrwrt-packages.git
```

## 致谢

PON 基础用户态组件基于上游 [pbs05/openwrt-pon-userspace](https://github.com/pbs05/openwrt-pon-userspace) 维护与扩展。
