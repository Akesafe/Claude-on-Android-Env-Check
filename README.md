<p align="center">
  <img src="docs/logo.png" width="96" alt="Claude手机环境监测" />
</p>

<h1 align="center">Claude 手机环境监测</h1>

<p align="center">
  中文 | <a href="README_EN.md">English</a>
</p>

<p align="center">
  轻量原生 Android 环境自检工具，用于排查本机暴露给 Claude 客户端的网络与系统风控信号，采用与Claude官方APP相同的权限与检测接口。
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Android-8.0%2B-3DDC84?logo=android&logoColor=white" />
  <img src="https://img.shields.io/badge/APK-~225%20KB-0F172A" />
  <img src="https://img.shields.io/badge/License-MIT-blue" />
</p>

<p align="center">
  <img src="docs/screenshots/main-leak.png" width="240" alt="大陆 IP 泄漏" />
</p>

## 检测项

检测依据与 Claude 官方包结构核验详见 [Claude 安卓版静态分析报告](docs/claude-apk-audit.md)。

| 项目           | 检测方式                                                                                               |
|:------------ |:-------------------------------------------------------------------------------------------------- |
| 出口 IP 地区     | 并行探测 HTTP/TCP、IPv6、UDP、DNS                                                                         |
| 本地代理状态       | `TRANSPORT_VPN`、`NET_CAPABILITY_NOT_VPN`、`tun`/`wg` 网卡及系统 HTTP 代理                                  |
| 时区与语言        | 系统 `TimeZone`、`Locale` 与出口 IP 时区比对                                                                 |
| 飞行模式         | `AIRPLANE_MODE_ON` 及广播实时监听                                                                         |
| 运营商 / SIM 地区 | 免权限 `TelephonyManager` 字段（SIM/网络国家码、CarrierId）                                                     |
| 系统完整性        | `verifiedbootstate`、`flash.locked`、Root/Hook 痕迹、GMS 状态。<u>仅供参考，以 Play Integrity API Checker 为准</u> |

详情页另附 `com.anthropic.claude` 安装来源与官方签名证书比对、本应用 SSAID 及一键复制报告。

## 联网与隐私

本工具仅在检测出口 IP 时访问以下公开接口，无自建后端，不收集或上传任何设备信息：

- HTTP 出口与归属地：`ipwho.is`、`ipinfo.io`
- IPv6 出口：`api6.ipify.org`、`v6.ident.me`
- UDP (STUN)：`stun.cloudflare.com`、`stun.l.google.com`、`stun.nextcloud.com`、`stun.sipgate.net`、`stun.voip.blackberry.com`（备用：`stun.miwifi.com`、`stun.qq.com`）
- 递归 DNS 出口：`whoami.akamai.net`

## 安装与编译

直接前往 [Releases](https://github.com/Akesafe/Claude-on-Android-Env-Check/releases) 下载 APK 安装（Android 8.0+）。

自行编译或运行单元测试：

```bash
./gradlew testDebugUnitTest
./gradlew assembleDebug
```

## 说明

- 本项目与 Anthropic 无任何隶属关系，仅作本地环境排查参考。
- 基于 [MIT License](LICENSE) 开源。
