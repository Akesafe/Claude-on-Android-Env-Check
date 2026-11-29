# Claude 安卓版静态分析报告：隐私边界、防风控要点与包结构核验

为了看看Android手机上的Claude究竟会收集哪些隐私信息，我对Claude官方APK文件进行了静态分析。

## 一、Anthropic 能/不能看到什么

以 `com.anthropic.claude`（v1.261104.19）的客户端权限与符号检测结果为准，按信号维度合并如下：

（这些信息APP大多**不需要申请权限**即可读取）

| 维度       | 项目                        | Anthropic 能否看到 | 具体内容与边界                                              |
|:-------- |:------------------------- |:-------------- | ---------------------------------------------------- |
| **设备标识** | Android ID (SSAID)        | 能              | **卸载重装后不变**，可用于标记设备，内容绑定“当前设备 + 应用签名”，仅恢复出厂设置会重置。    |
| **设备标识** | Firebase 安装实例 ID          | 能              | 由 Firebase Installations SDK 生成，卸载重装后重新分配。           |
| **环境校验** | Google Play Integrity     | 能              | 校验真机状态、系统完整性（Bootloader/Root 异常）及安装包签名。              |
| **网络状态** | VPN 开启状态                  | 能              | 客户端本地显式检测 VPN 通道并记录状态。                               |
| **网络状态** | 飞行模式切换                    | 能              | 客户端监听系统飞行模式切换广播，同时通过网络状态接口感知断网与蜂窝变化。                 |
| **网络状态** | 运营商与 SIM 信息               | 能              | 读取运营商名称/代码、网络国家码及 SIM 国家码。                           |
| **渠道归因** | Google Play 安装来源          | 能              | 返回商店引荐参数、点击与安装时间戳、首装版本号。                             |
| **敏感权限** | 定位 / 麦克风 / 日历 / 健康数据      | 授权后能           | 均为运行时权限（含 41 项 Health Connect 只读权限），未授权则无法读取。        |
| **设备标识** | IMEI / 硬件序列号 / 真实 MAC     | 不能             | Android 10+ 系统拦截；包内也未申请 `READ_PHONE_STATE`，无相关读取调用。  |
| **设备标识** | DRM 设备 ID (Widevine ID)   | 未见读取           | 包内 `MediaDrm` 仅用于音视频播放支持，未调用读取 `deviceUniqueId` 的接口。 |
| **设备标识** | Google 广告 ID / App Set ID | 未见读取           | 未申请 `AD_ID` 权限，包内未引用相关接口。                            |

## 二、普通用户防风控要点

1. **保持网络出口稳定**：客户端直接标记本地 VPN 状态，服务端也会识别出口 IP 归属。尽量使用稳定、干净的固定节点，避免短时间内跨国家/地区频繁切换代理或反复开关飞行模式。
2. **卸载重装不能抹除设备关联**：SSAID 在同一设备的同一签名包下卸载重装后保持不变。在同一台手机上反复卸载重装并批量注册或切换账号，依然会被关联到同一设备标识。
3. **保持系统环境与安装包完整**：包内集成了 Google Play Integrity 校验。使用第三方修改版、重签名多开包，或在解锁 Bootloader、Root 隐藏异常的环境中登录主力账号，容易直接触发完整性校验失败。
4. **按需授予运行时权限**：定位、麦克风、日历以及 41 项 Health Connect 健康数据均需手动授权。不需要对应功能时保持拒绝即可，不影响基础对话使用。

## 三、安装包结构与元数据

样本文件：`claude-1-261104-19.xapk`（压缩大小 43 MB，解压后 94,955,866 字节）

* **XAPK SHA-256**：`cf041b02cedc6f2db30e5d2340d0d8bdb240f3131b741ae0bf42c5a29711a6b3`
* **包内结构**：无 `manifest.json`，共包含 39 个 APK（Google Play App Bundle 导出的 Split APK 集合）：
  * 主包：`com.anthropic.claude.apk`（61.2 MB，1,616 个条目，含 `classes.dex` 至 `classes6.dex` 共 6 个 DEX，总计 253,421 条字符串）。
  * ABI 分包（3 个）：`config.arm64_v8a.apk`、`config.armeabi_v7a.apk`、`config.x86_64.apk`。
  * 屏幕密度分包（6 个）：`mdpi`、`hdpi`、`xhdpi`、`xxhdpi`、`xxxhdpi`、`tvdpi`。
  * 语言资源分包（29 个）：含 `config.zh.apk` 等。
* **清单元数据（`AndroidManifest.xml`）**：
  * `package`: `com.anthropic.claude`
  * `versionName`: `1.261104.19`（[Uptodown 历史版本记录](https://claude.en.uptodown.com/android/versions)）
  * `versionCode`: `26110419`
  * `minSdkVersion`: `32`（Android 12L）
  * `targetSdkVersion`: `37`
* **声明权限分布（`<uses-permission>` 共 65 项）**：
  * Health Connect 健康只读权限：41 项（`android.permission.health.READ_*`）。
  * 常规敏感权限：6 项（`ACCESS_FINE_LOCATION`、`ACCESS_COARSE_LOCATION`、`RECORD_AUDIO`、`READ_CALENDAR`、`WRITE_CALENDAR`、`WRITE_EXTERNAL_STORAGE` 限 `maxSdkVersion=28`）。
  * 网络、后台、通知与安全辅助权限：13 项（含 `INTERNET`、`ACCESS_NETWORK_STATE`、`POST_NOTIFICATIONS`、`FOREGROUND_SERVICE*`、`DETECT_SCREEN_CAPTURE`、`HIDE_OVERLAY_WINDOWS`、`RECEIVE_BOOT_COMPLETED`、`WAKE_LOCK`、`VIBRATE`、`MODIFY_AUDIO_SETTINGS`、`com.google.android.c2dm.permission.RECEIVE`）。
  * 计费、归因、生物识别与闹钟权限：5 项（`com.android.vending.BILLING`、`com.google.android.finsky.permission.BIND_GET_INSTALL_REFERRER_SERVICE`、`USE_BIOMETRIC`、`SET_ALARM`、`com.anthropic.claude.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`）。
* **`arm64-v8a` 原生库（10 个 `.so`）**：
  `libandroidmath.so`、`libandroidx.graphics.path.so`、`libdatastore_shared_counter.so`、`libopus_jni.so`、`libsentry-android.so`、`libsentry.so`、`libsqliteJni.so`、`libvoice_io.so`、`libvoiceclient.so`、`libwebrtc_apm.so`。

## 四、签名信息与关键字段明细

### 1. 签名块与证书指纹

本包仅使用 APK Signature Scheme v2（`0x7109871a`）与 v3（`0xf05368c0`），无传统 v1 JAR 签名（`META-INF/*.RSA`）。主包与全部 38 个分包证书完全一致，v2 分块摘要与 RSA-SHA512（算法 ID `0x0104`）验签通过。

| 字段                   | 实测值                                                                                                                            |
|:-------------------- |:------------------------------------------------------------------------------------------------------------------------------ |
| **Subject / Issuer** | `C=US, ST=California, L=Mountain View, O=Google Inc., OU=Android, CN=Android`                                                  |
| **有效期**              | `2024-05-31 18:30:20 GMT` 至 `2054-05-31 18:30:20 GMT`                                                                          |
| **MD5**              | `2e746b8a2e01023c55ed06b2945690c6`（与 [Uptodown](https://claude.en.uptodown.com/android) 一致）                                    |
| **SHA-1**            | `A2:FC:9D:B5:A6:A9:FE:2E:36:94:A3:3C:F3:2A:AA:99:41:FD:5A:1D`（与 [Aptoide](https://claude-anthropic-pbc.en.aptoide.com/app) 一致） |
| **SHA-256**          | `30:5A:1E:8A:43:2E:5E:C0:C6:12:B2:46:53:59:C3:B8:8E:3C:95:D6:25:35:99:AC:60:88:56:2B:81:8B:64:A0`                              |

### 2. DEX 符号表与字符串命中记录

| 检测项                     | DEX 命中符号 / 字符串                                                                                                                                                                                                                           | 未命中项（排除依据）                                                                                                                |
|:----------------------- |:---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |:------------------------------------------------------------------------------------------------------------------------- |
| **Android ID (SSAID)**  | `Landroid/provider/Settings$Secure;->getString`、精确字符串 `"android_id"`                                                                                                                                                                     | —                                                                                                                         |
| **VPN 检测**              | `classes3.dex`: `ConversationHost.vpnMark.isVpn threw`；`classes2.dex`: `vpn_active`、`VPN`；`NetworkCapabilities->hasTransport`、`hasCapability`、`NetworkInterface->getNetworkInterfaces`                                                   | —                                                                                                                         |
| **飞行模式**                | `classes2.dex`: `android.intent.action.AIRPLANE_MODE`；`Settings$Global->getInt`                                                                                                                                                          | 全包字符串未出现 `"airplane_mode_on"`                                                                                             |
| **Play Integrity**      | `PlayIntegrityCreditClaimAttester`、`requestIntegrityToken(%s)`                                                                                                                                                                           | —                                                                                                                         |
| **TelephonyManager**    | 仅 10 个网络/运营商方法：`getNetworkOperator`、`getNetworkOperatorName`、`getNetworkCountryIso`、`getSimOperator`、`getSimCountryIso`、`getSimCarrierId`、`getSimCarrierIdName`、`getPhoneType`、`registerTelephonyCallback`、`unregisterTelephonyCallback` | 无 `getImei`、`getMeid`、`getSerial`、`TelephonyManager.getDeviceId`（命中的 `getDeviceId` 属于 `Context`/`KeyEvent`/`MotionEvent`） |
| **MAC 地址**              | 无                                                                                                                                                                                                                                        | `WifiInfo` / `NetworkInterface` 下无 `getMacAddress`、`getHardwareAddress`                                                   |
| **MediaDrm / Widevine** | 26 个方法（含 `openSession`、`getKeyRequest`、`getPropertyString`、`getSecurityLevel`、`Landroidx/media3/exoplayer/drm/MediaDrmCallbackException;`）                                                                                               | 无 `getPropertyByteArray`、无 `"deviceUniqueId"`、无 Widevine UUID（`edef8ba9-79d6-4ace-a3c8-27dcd51d21ed`）                     |
| **第三方遥测 / 统计 SDK**      | `Lio/sentry/`（1,191 条）、`Lcom/datadog/`（127 条）、`Lcom/segment/`（68 条）、`FirebaseInstallations`（3 条）                                                                                                                                         | 无 `AdvertisingIdClient`、`AppSetIdClient`、`AppsFlyer`、`Adjust`、`ThreatMetrix`、`Forter`                                     |

## 五、本地复现命令

```bash
# 1. 校验 XAPK 哈希并解压
sha256sum claude-1-261104-19.xapk
unzip -q claude-1-261104-19.xapk -d /tmp/claude_audit

# 2. 校验 APK v2/v3 签名并输出证书指纹
apksigner verify --verbose --print-certs /tmp/claude_audit/com.anthropic.claude.apk

# 3. 扫描全部 DEX 字符串（免反编译）
python3 - << 'EOF'
import zipfile, struct

apk = "/tmp/claude_audit/com.anthropic.claude.apk"
targets = [
    "android_id", "deviceUniqueId", "edef8ba9-79d6-4ace-a3c8-27dcd51d21ed",
    "AIRPLANE_MODE", "vpn_active", "isVpn", "PlayIntegrity", "requestIntegrityToken"
]
with zipfile.ZipFile(apk) as z:
    for name in sorted(n for n in z.namelist() if n.endswith(".dex")):
        dex = z.read(name)
        s_size, s_off = struct.unpack_from("<II", dex, 56)
        for i in range(s_size):
            p = struct.unpack_from("<I", dex, s_off + i * 4)[0]
            while dex[p] & 0x80: p += 1
            p += 1
            s = dex[p:dex.index(0, p)].decode("utf-8", errors="ignore")
            for t in targets:
                if t in s and len(s) < 100:
                    print(f"[{name}] ({t}) -> {s}")
EOF
```

## 参考来源

1. [Uptodown — Claude for Android 官方包信息与证书 MD5](https://claude.en.uptodown.com/android)
2. [Uptodown — Claude (Android) 历史版本列表](https://claude.en.uptodown.com/android/versions)
3. [Aptoide — Claude by Anthropic 签名信息](https://claude-anthropic-pbc.en.aptoide.com/app)
4. [Android Developers — Google Play Install Referrer 指南](https://developer.android.com/google/play/installreferrer?hl=zh-cn)
5. [Android Developers — Play Install Referrer API 技术参考](https://developer.android.com/google/play/installreferrer/igetinstallreferrerservice?hl=zh-cn)
6. [B1anYu/claude-telemetry-audit — Claude 三端遥测与隐私审计（Android 端 Sift 与网卡 IPv6 实测）](https://github.com/B1anYu/claude-telemetry-audit/blob/main/telemetry/android.md)

## 技术支持

GPT-6.2 Astra | Gemini 4 Neon


