# NNRRWrt Userspace & LuCI Packages (`nnrrwrt-packages`)

English | [简体中文](README_zh.md)

Userspace daemon, CLI, and LuCI application feed for [NNRRWrt](https://github.com/grislux55/nnrrwrt).

## Packages

| Package | Description |
| --- | --- |
| `luci-app-nnrrwrt-dashboard` | Real-time optical gateway dashboard for ports, optical telemetry, traffic, offload, and thermal status |
| `luci-app-nnrrwrt-advanced` | Unified LuCI controls for hardware offload, adaptive interrupt coalescing, TCP congestion, hardware/software QoS, client rate limiting, and thermal management |
| `airoha-pond` | Rust OMCI and OAM protocol daemon for PON line management |
| `airoha-ponctl` | CLI utility for PON line control and optical diagnostics |
| `airoha-pon-debug` | PON state snapshot and diagnostic collector |
| `luci-app-pon` | LuCI PON configuration, board identity editor, and read-only critical partition backup |
| `airoha-tr069-fake` | Isolated dual-stack TR-069 (CWMP) virtual sandbox daemon |
| `luci-app-tr069-fake` | LuCI configuration and sanitized audit log viewer for the TR-069 sandbox |
| `luci-app-iptv` | Dedicated IPTV bridge isolation configuration |

## Feed Integration

```text
src-git nnrrwrt_packages https://github.com/grislux55/nnrrwrt-packages.git
```

## Credits

Built on upstream PON userspace components from [pbs05/openwrt-pon-userspace](https://github.com/pbs05/openwrt-pon-userspace).
