package com.example.risksignalinspector;

import android.annotation.SuppressLint;
import android.content.Context;
import android.content.pm.InstallSourceInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.os.LocaleList;
import android.provider.Settings;
import android.telephony.TelephonyManager;
import android.util.Log;

import com.example.risksignalinspector.SignalModels.AuditSnapshot;
import com.example.risksignalinspector.SignalModels.DetailEntry;
import com.example.risksignalinspector.SignalModels.ExitIpStatus;
import com.example.risksignalinspector.SignalModels.IpResult;
import com.example.risksignalinspector.SignalModels.Level;
import com.example.risksignalinspector.SignalModels.SimpleRow;

import java.io.File;
import java.lang.reflect.Method;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;

public final class SignalCollectors {

    private static final String TAG = "SignalCollectors";

    public static final String CLAUDE_PKG = "com.anthropic.claude";
    public static final String OFFICIAL_CLAUDE_SHA256 =
            "30:5A:1E:8A:43:2E:5E:C0:C6:12:B2:46:53:59:C3:B8:8E:3C:95:D6:25:35:99:AC:60:88:56:2B:81:8B:64:A0";
    public static final String OFFICIAL_CLAUDE_SHA1 =
            "A2:FC:9D:B5:A6:A9:FE:2E:36:94:A3:3C:F3:2A:AA:99:41:FD:5A:1D";
    public static final String OFFICIAL_CLAUDE_MD5 =
            "2e746b8a2e01023c55ed06b2945690c6";

    private SignalCollectors() {
    }

    @SuppressLint("HardwareIds")
    public static AuditSnapshot collect(Context context, IpResult ipResult) {
        AuditSnapshot snap = new AuditSnapshot();
        ConnectivityManager cm = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);

        collectExitIp(context, snap, cm, ipResult);
        collectProxyAndVpn(context, snap, cm);
        collectTimezoneAndLocale(context, snap, ipResult);
        collectAirplaneMode(context, snap);
        collectCarrierAndSim(context, snap);
        collectSystemIntegrity(context, snap);
        collectClaudePackage(context, snap);
        collectSsaid(context, snap);

        return snap;
    }

    static ExitIpStatus evaluateExitIpStatus(IpResult ipResult) {
        return evaluateExitIpStatus(ipResult, false);
    }

    static ExitIpStatus evaluateExitIpStatus(IpResult ipResult, boolean hasLocalCnIpv6) {
        if (ipResult == null || !ipResult.finished) return ExitIpStatus.PENDING;
        if (ipResult.hasAnyCnLeak() || hasLocalCnIpv6) return ExitIpStatus.LEAK;
        if (ipResult.isAllFailed()) return ExitIpStatus.ALL_FAILED;
        if (!ipResult.success) return ExitIpStatus.PARTIAL_FAILED;
        return ExitIpStatus.OK;
    }

    // 1. 出口 IP（HTTP / IPv6 / WebRTC / DNS + 本机网卡大陆 IPv6）
    private static void collectExitIp(Context ctx, AuditSnapshot snap, ConnectivityManager cm, IpResult ipResult) {
        List<String> localV6List = new ArrayList<>();
        String localCnIpv6 = scanLocalGlobalIpv6(localV6List);
        boolean hasLocalCnIpv6 = localCnIpv6 != null;

        ExitIpStatus status = evaluateExitIpStatus(ipResult, hasLocalCnIpv6);
        snap.hasCnIpLeak = (status == ExitIpStatus.LEAK);

        String title = ctx.getString(R.string.row_exit_ip);
        String brief = (status == ExitIpStatus.PENDING)
                ? ctx.getString(R.string.ip_checking_brief)
                : ipResult.briefLines(ctx);
        if (status != ExitIpStatus.PENDING && hasLocalCnIpv6) {
            brief = brief + "\n" + ctx.getString(R.string.ip_local_nic_cn_leak, localCnIpv6);
        }

        SimpleRow row;
        switch (status) {
            case PENDING:
                row = new SimpleRow(title, ctx.getString(R.string.status_checking), brief, Level.NEUTRAL, R.drawable.ic_globe);
                break;
            case LEAK:
                row = new SimpleRow(title, ctx.getString(R.string.status_leak), brief, Level.ALERT, R.drawable.ic_globe);
                break;
            case ALL_FAILED:
                row = new SimpleRow(title, ctx.getString(R.string.status_query_failed), brief, Level.WARN, R.drawable.ic_globe);
                break;
            case PARTIAL_FAILED:
                row = new SimpleRow(title, ctx.getString(R.string.status_partial_failed), brief, Level.WARN, R.drawable.ic_globe);
                break;
            default:
                row = new SimpleRow(title, ctx.getString(R.string.status_ok), brief, Level.OK, R.drawable.ic_globe);
                break;
        }
        addRow(snap, row);

        String sysDnsInfo = collectSystemDnsInfo(ctx, cm);
        String localV6Info = ctx.getString(R.string.lbl_local_v6,
                localV6List.isEmpty() ? ctx.getString(R.string.lbl_none) : join(localV6List, "; "));
        snap.techDetails.add(new DetailEntry(
                ctx.getString(R.string.detail_title_ip),
                (ipResult != null ? ipResult.detailText(ctx) : ctx.getString(R.string.ip_not_finished))
                        + "\n\n" + sysDnsInfo
                        + "\n" + localV6Info,
                true
        ));
    }

    // 2. 本地代理状态
    private static void collectProxyAndVpn(Context ctx, AuditSnapshot snap, ConnectivityManager cm) {
        boolean activeVpnTransport = false;
        boolean notVpnCapFalse = false;
        boolean anyVpnNet = false;
        List<String> transports = new ArrayList<>();

        if (cm != null) {
            try {
                Network active = cm.getActiveNetwork();
                if (active != null) {
                    NetworkCapabilities caps = cm.getNetworkCapabilities(active);
                    if (caps != null) {
                        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                            activeVpnTransport = true;
                            transports.add("VPN");
                        }
                        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                            notVpnCapFalse = true;
                        }
                        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI))
                            transports.add(ctx.getString(R.string.transport_wifi));
                        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR))
                            transports.add(ctx.getString(R.string.transport_cellular));
                        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))
                            transports.add(ctx.getString(R.string.transport_ethernet));
                    }
                }
            } catch (Exception e) {
                Log.w(TAG, "Failed to inspect active network", e);
            }

            try {
                @SuppressWarnings("deprecation")
                Network[] all = cm.getAllNetworks();
                if (all != null) {
                    for (Network n : all) {
                        NetworkCapabilities c = cm.getNetworkCapabilities(n);
                        if (c != null && (c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                                || !c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN))) {
                            anyVpnNet = true;
                        }
                    }
                }
            } catch (Exception e) {
                Log.w(TAG, "Failed to inspect all networks", e);
            }
        }

        List<String> vpnIfaces = new ArrayList<>();
        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            if (ifaces != null) {
                while (ifaces.hasMoreElements()) {
                    NetworkInterface nif = ifaces.nextElement();
                    if (!nif.isUp()) continue;
                    String name = nif.getName().toLowerCase(Locale.US);
                    if (name.startsWith("tun") || name.startsWith("ppp")
                            || name.startsWith("wg") || name.startsWith("ipsec")
                            || name.startsWith("utun") || name.startsWith("tap")) {
                        vpnIfaces.add(nif.getName());
                    }
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "Failed to enumerate network interfaces", e);
        }

        String proxyHost = System.getProperty("http.proxyHost");
        String proxyPort = System.getProperty("http.proxyPort");
        boolean hasProxy = proxyHost != null && !proxyHost.trim().isEmpty();
        boolean vpnOn = activeVpnTransport || notVpnCapFalse || anyVpnNet || !vpnIfaces.isEmpty();

        String title = ctx.getString(R.string.row_proxy_vpn);
        if (vpnOn) {
            String brief = vpnIfaces.isEmpty()
                    ? ctx.getString(R.string.vpn_detected_fallback)
                    : ctx.getString(R.string.vpn_iface_prefix, join(vpnIfaces, ", "));
            addRow(snap, new SimpleRow(title, ctx.getString(R.string.status_vpn_on), brief, Level.WARN, R.drawable.ic_vpn_lock));
        } else if (hasProxy) {
            addRow(snap, new SimpleRow(title, ctx.getString(R.string.status_proxy_on),
                    proxyHost + ":" + emptyDash(proxyPort), Level.WARN, R.drawable.ic_vpn_lock));
        } else {
            addRow(snap, new SimpleRow(title, ctx.getString(R.string.status_off),
                    transports.isEmpty() ? ctx.getString(R.string.net_none) : join(transports, " + "), Level.OK, R.drawable.ic_vpn_lock));
        }

        boolean isZh = isChineseUi(ctx);
        String none = ctx.getString(R.string.lbl_none);
        snap.techDetails.add(new DetailEntry(
                ctx.getString(R.string.detail_title_vpn),
                "hasTransport(TRANSPORT_VPN): " + (activeVpnTransport || anyVpnNet)
                        + "\n!hasCapability(NET_CAPABILITY_NOT_VPN): " + notVpnCapFalse
                        + (isZh ? "\n虚拟网卡: " : "\nVirtual Interfaces: ") + (vpnIfaces.isEmpty() ? none : join(vpnIfaces, ", "))
                        + (isZh ? "\n当前传输层: " : "\nActive Transports: ") + (transports.isEmpty() ? none : join(transports, " + "))
                        + (isZh ? "\n系统 HTTP 代理: " : "\nSystem HTTP Proxy: ") + (hasProxy ? (proxyHost + ":" + emptyDash(proxyPort)) : none),
                true
        ));
    }

    // 3. 系统时区与语言
    private static void collectTimezoneAndLocale(Context ctx, AuditSnapshot snap, IpResult ipResult) {
        TimeZone tz = TimeZone.getDefault();
        String tzId = tz.getID();
        String utcStr = formatUtcOffset(tz.getOffset(System.currentTimeMillis()));

        Locale defaultLocale = Locale.getDefault();
        String langTag = defaultLocale.toLanguageTag();
        String localeCountry = defaultLocale.getCountry().toUpperCase(Locale.US);

        boolean isChinaTz = isMainlandChinaTimezone(tzId);
        boolean isChinaLocale = "CN".equals(localeCountry);
        boolean tzMismatchWithIp = ipResult != null && ipResult.finished && ipResult.success
                && !ipResult.timezoneId.isEmpty()
                && !ipResult.timezoneId.equalsIgnoreCase(tzId);

        String title = ctx.getString(R.string.row_tz_locale);
        String tzLangBrief = tzId + " (" + utcStr + ") · " + langTag;
        if (isChinaTz || isChinaLocale) {
            String badge = (isChinaTz && tzMismatchWithIp) ? ctx.getString(R.string.status_cn_tz_mismatch)
                    : (isChinaTz ? ctx.getString(R.string.status_cn_tz) : ctx.getString(R.string.status_cn_locale));
            addRow(snap, new SimpleRow(title, badge, tzLangBrief, Level.WARN, R.drawable.ic_clock));
        } else if (tzMismatchWithIp) {
            addRow(snap, new SimpleRow(title, ctx.getString(R.string.status_tz_mismatch),
                    tzLangBrief + " (IP: " + ipResult.timezoneId + ")", Level.WARN, R.drawable.ic_clock));
        } else {
            addRow(snap, new SimpleRow(title, ctx.getString(R.string.status_ok), tzLangBrief, Level.OK, R.drawable.ic_clock));
        }

        StringBuilder localeListStr = new StringBuilder();
        LocaleList ll = LocaleList.getDefault();
        for (int i = 0; i < ll.size(); i++) {
            if (i > 0) localeListStr.append(", ");
            localeListStr.append(ll.get(i).toLanguageTag());
        }
        boolean isZh = isChineseUi(ctx);
        snap.techDetails.add(new DetailEntry(
                ctx.getString(R.string.detail_title_tz),
                (isZh ? "系统时区 ID: " : "System TimeZone ID: ") + tzId + " (" + utcStr + ")\n"
                        + (isZh ? "时区名称: " : "Display Name: ") + tz.getDisplayName() + "\n"
                        + (isZh ? "出口 IP 时区: " : "Exit IP TimeZone: ")
                        + (ipResult != null && !ipResult.timezoneId.isEmpty() ? ipResult.timezoneId : "—") + "\n"
                        + (isZh ? "首选语言: " : "Primary Locale: ") + langTag
                        + (isZh ? " (地区码: " : " (Region: ") + emptyDash(localeCountry) + ")\n"
                        + (isZh ? "语言偏好列表: " : "Locale List: ") + localeListStr.toString(),
                true
        ));
    }

    // 4. 飞行模式
    private static void collectAirplaneMode(Context ctx, AuditSnapshot snap) {
        boolean airplaneOn = Settings.Global.getInt(
                ctx.getContentResolver(), Settings.Global.AIRPLANE_MODE_ON, 0) != 0;
        addRow(snap, new SimpleRow(
                ctx.getString(R.string.row_airplane),
                ctx.getString(airplaneOn ? R.string.status_on : R.string.status_off),
                ctx.getString(airplaneOn ? R.string.airplane_on_brief : R.string.airplane_off_brief),
                airplaneOn ? Level.WARN : Level.OK,
                R.drawable.ic_airplane
        ));
    }

    // 5. SIM 卡与运营商地区（保留异常保护以兼容定制 ROM）
    private static void collectCarrierAndSim(Context ctx, AuditSnapshot snap) {
        try {
            TelephonyManager tm = (TelephonyManager) ctx.getSystemService(Context.TELEPHONY_SERVICE);
            if (tm == null) return;

            String netOp = emptyDash(tm.getNetworkOperator());
            String netOpName = emptyDash(tm.getNetworkOperatorName());
            String netIso = emptyDash(tm.getNetworkCountryIso()).toUpperCase(Locale.US);
            String simOp = emptyDash(tm.getSimOperator());
            String simIso = emptyDash(tm.getSimCountryIso()).toUpperCase(Locale.US);
            String carrierId = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                    ? String.valueOf(tm.getSimCarrierId()) : "—";
            CharSequence cnSeq = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                    ? tm.getSimCarrierIdName() : null;
            String carrierName = (cnSeq != null && cnSeq.length() > 0) ? cnSeq.toString() : "—";

            boolean isCnSim = "CN".equals(simIso) || "CN".equals(netIso);
            boolean hasAnySim = !"—".equals(simIso) || !"—".equals(netIso);
            String title = ctx.getString(R.string.row_carrier_sim);

            if (!hasAnySim) {
                addRow(snap, new SimpleRow(title, ctx.getString(R.string.status_no_sim),
                        ctx.getString(R.string.sim_none_brief), Level.OK, R.drawable.ic_sim));
            } else {
                String brief = ctx.getString(R.string.sim_detail_brief, simIso, netIso)
                        + ("—".equals(netOpName) ? "" : " · " + netOpName);
                addRow(snap, new SimpleRow(
                        title,
                        ctx.getString(isCnSim ? R.string.status_cn_sim : R.string.status_non_cn_sim),
                        brief,
                        isCnSim ? Level.WARN : Level.OK,
                        R.drawable.ic_sim
                ));
            }

            snap.techDetails.add(new DetailEntry(
                    ctx.getString(R.string.detail_title_sim),
                    "NetworkOperatorName: " + netOpName
                            + "\nNetworkOperator: " + netOp
                            + "\nNetworkCountryIso: " + netIso
                            + "\nSimOperator: " + simOp
                            + "\nSimCountryIso: " + simIso
                            + "\nSimCarrierId / Name: " + carrierId + " / " + carrierName,
                    true
            ));
        } catch (Exception e) {
            Log.w(TAG, "Failed to collect telephony info", e);
        }
    }

    // 6. 系统完整性
    private static void collectSystemIntegrity(Context ctx, AuditSnapshot snap) {
        String vbState = getSystemProp("ro.boot.verifiedbootstate");
        String flashLocked = getSystemProp("ro.boot.flash.locked");
        String vbmetaState = getSystemProp("ro.boot.vbmeta.device_state");
        String debuggable = getSystemProp("ro.debuggable");
        String tags = Build.TAGS != null ? Build.TAGS : "—";

        boolean blAbnormal = "orange".equalsIgnoreCase(vbState)
                || "yellow".equalsIgnoreCase(vbState)
                || "red".equalsIgnoreCase(vbState)
                || "0".equals(flashLocked)
                || "unlocked".equalsIgnoreCase(vbmetaState)
                || tags.contains("test-keys")
                || "1".equals(debuggable);

        List<String> rootTraces = detectRootTraces(ctx);
        boolean rootAbnormal = !rootTraces.isEmpty();
        String playVer = getInstalledVersion(ctx, "com.android.vending");
        String gmsVer = getInstalledVersion(ctx, "com.google.android.gms");
        boolean noGms = (playVer == null || gmsVer == null);

        String title = ctx.getString(R.string.row_integrity);
        String piDisclaimer = ctx.getString(R.string.pi_disclaimer);
        if (blAbnormal || rootAbnormal) {
            String reason = blAbnormal && rootAbnormal ? ctx.getString(R.string.integrity_both_abnormal)
                    : (blAbnormal ? ctx.getString(R.string.integrity_bl_abnormal)
                    : ctx.getString(R.string.integrity_root_abnormal));
            addRow(snap, new SimpleRow(title, ctx.getString(R.string.status_abnormal),
                    reason + "\n" + piDisclaimer, Level.ALERT, R.drawable.ic_shield));
        } else if (noGms) {
            addRow(snap, new SimpleRow(title, ctx.getString(R.string.status_no_gms),
                    ctx.getString(R.string.integrity_no_gms_brief) + "\n" + piDisclaimer, Level.WARN, R.drawable.ic_shield));
        } else {
            addRow(snap, new SimpleRow(title, ctx.getString(R.string.status_ok),
                    ctx.getString(R.string.integrity_ok_brief) + "\n" + piDisclaimer, Level.OK, R.drawable.ic_shield));
        }

        boolean isZh = isChineseUi(ctx);
        String notInstalled = ctx.getString(R.string.lbl_not_installed);
        snap.techDetails.add(new DetailEntry(
                ctx.getString(R.string.detail_title_integrity),
                (isZh ? "设备: " : "Device: ") + Build.MANUFACTURER + " " + Build.MODEL
                        + " (Android " + Build.VERSION.RELEASE + ")\n"
                        + "VerifiedBoot: " + emptyDash(vbState) + " | flash.locked: " + emptyDash(flashLocked)
                        + " | vbmeta: " + emptyDash(vbmetaState) + "\n"
                        + "Build.TAGS: " + tags + " | ro.debuggable: " + emptyDash(debuggable) + "\n"
                        + (isZh ? "Root/Hook 扫描: " : "Root/Hook Scan: ")
                        + (rootTraces.isEmpty() ? ctx.getString(R.string.lbl_not_detected) : join(rootTraces, "; ")) + "\n"
                        + (isZh ? "Play 商店: " : "Play Store: ") + (playVer != null ? playVer : notInstalled)
                        + " | GMS: " + (gmsVer != null ? gmsVer : notInstalled),
                true
        ));
    }

    // 7. Claude 安装包核验（仅详情可见）
    private static void collectClaudePackage(Context ctx, AuditSnapshot snap) {
        PackageManager pm = ctx.getPackageManager();
        PackageInfo claudeInfo = getPackageWithCerts(pm, CLAUDE_PKG);
        if (claudeInfo == null) {
            snap.claudeInstalled = false;
            snap.techDetails.add(new DetailEntry(
                    ctx.getString(R.string.detail_title_claude_missing),
                    ctx.getString(R.string.detail_claude_missing_body),
                    false));
            return;
        }

        snap.claudeInstalled = true;
        String installer = getInstallerSource(pm, CLAUDE_PKG);
        byte[] cert = extractFirstCertBytes(claudeInfo);
        String readFailed = ctx.getString(R.string.lbl_read_failed);
        String sha256 = cert != null ? digestHex(cert, "SHA-256", true) : readFailed;
        String sha1 = cert != null ? digestHex(cert, "SHA-1", true) : readFailed;
        String md5 = cert != null ? digestHex(cert, "MD5", false).toLowerCase(Locale.US) : readFailed;
        boolean sigOk = OFFICIAL_CLAUDE_SHA256.equalsIgnoreCase(sha256)
                && OFFICIAL_CLAUDE_SHA1.equalsIgnoreCase(sha1)
                && OFFICIAL_CLAUDE_MD5.equalsIgnoreCase(md5);

        boolean isZh = isChineseUi(ctx);
        snap.techDetails.add(new DetailEntry(
                ctx.getString(R.string.detail_title_claude),
                (isZh ? "版本: " : "Version: ") + emptyDash(claudeInfo.versionName) + "\n"
                        + (isZh ? "安装来源: " : "Installer: ")
                        + (installer != null ? installer : ctx.getString(R.string.lbl_unknown_sideload)) + "\n"
                        + (isZh ? "官方证书比对: " : "Official Cert Match: ")
                        + ctx.getString(sigOk ? R.string.lbl_match : R.string.lbl_mismatch) + "\n"
                        + "SHA-256: " + sha256 + "\n"
                        + "SHA-1: " + sha1 + "\n"
                        + "MD5: " + md5,
                true
        ));
    }

    // 8. 设备 SSAID（仅详情可见）
    @SuppressLint("HardwareIds")
    private static void collectSsaid(Context ctx, AuditSnapshot snap) {
        String ssaid = ctx.getString(R.string.lbl_read_failed);
        try {
            String v = Settings.Secure.getString(ctx.getContentResolver(), Settings.Secure.ANDROID_ID);
            if (v != null && !v.isEmpty()) ssaid = v;
        } catch (Exception e) {
            Log.w(TAG, "Failed to read ANDROID_ID", e);
        }
        snap.techDetails.add(new DetailEntry(
                ctx.getString(R.string.detail_title_ssaid),
                ssaid + "\n" + ctx.getString(R.string.detail_ssaid_note),
                true
        ));
    }

    private static boolean isChineseUi(Context ctx) {
        return ctx.getResources().getConfiguration().getLocales().get(0).getLanguage().startsWith("zh");
    }

    private static void addRow(AuditSnapshot snap, SimpleRow row) {
        snap.mainRows.add(row);
        if (row.level == Level.ALERT) snap.alertCount++;
        else if (row.level == Level.WARN) snap.warnCount++;
    }

    private static String scanLocalGlobalIpv6(List<String> allGlobalOut) {
        String firstCnIpv6 = null;
        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            if (ifaces != null) {
                while (ifaces.hasMoreElements()) {
                    NetworkInterface nif = ifaces.nextElement();
                    if (!nif.isUp()) continue;
                    Enumeration<InetAddress> addrs = nif.getInetAddresses();
                    while (addrs.hasMoreElements()) {
                        InetAddress a = addrs.nextElement();
                        if (a instanceof Inet6Address && !a.isLoopbackAddress() && !a.isLinkLocalAddress()) {
                            String host = a.getHostAddress();
                            int pct = host.indexOf('%');
                            if (pct > 0) host = host.substring(0, pct);
                            allGlobalOut.add(nif.getName() + ": " + host);
                            if (firstCnIpv6 == null && isMainlandChinaIpv6(a.getAddress())) {
                                firstCnIpv6 = host;
                            }
                        }
                    }
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "Failed to collect local IPv6 addresses", e);
        }
        return firstCnIpv6;
    }

    /**
     * 匹配中国大陆主要运营商与教育网的公网 IPv6 分配段（APNIC 官方大段）：
     * 电信 240e::/18、移动 2409:8000::/20、联通 2408:8000::/20、
     * 广电 240a:4000::/21、教育网 2001:da8::/32 / 2001:250::/32 / 240c:c000::/20。
     */
    static boolean isMainlandChinaIpv6(byte[] addr) {
        if (addr == null || addr.length != 16) return false;
        int b0 = addr[0] & 0xFF;
        int b1 = addr[1] & 0xFF;
        int b2 = addr[2] & 0xFF;
        int b3 = addr[3] & 0xFF;
        if (b0 == 0x24 && b1 == 0x0E && (b2 & 0xC0) == 0x00) return true; // China Telecom 240e::/18
        if (b0 == 0x24 && b1 == 0x09 && (b2 & 0xF0) == 0x80) return true; // China Mobile 2409:8000::/20
        if (b0 == 0x24 && b1 == 0x08 && (b2 & 0xF0) == 0x80) return true; // China Unicom 2408:8000::/20
        if (b0 == 0x24 && b1 == 0x0A && (b2 & 0xF8) == 0x40) return true; // China Broadnet 240a:4000::/21
        if (b0 == 0x24 && b1 == 0x0C && (b2 & 0xF0) == 0xC0) return true; // CERNET 240c:c000::/20
        if (b0 == 0x20 && b1 == 0x01 && b2 == 0x0D && b3 == 0xA8) return true; // CERNET2 2001:da8::/32
        if (b0 == 0x20 && b1 == 0x01 && b2 == 0x02 && b3 == 0x50) return true; // CERNET 2001:250::/32
        return false;
    }

    private static String collectSystemDnsInfo(Context ctx, ConnectivityManager cm) {
        if (cm == null) return ctx.getString(R.string.lbl_sys_dns_unavail);
        try {
            Network active = cm.getActiveNetwork();
            if (active == null) return ctx.getString(R.string.lbl_sys_dns_no_net);
            LinkProperties lp = cm.getLinkProperties(active);
            if (lp == null) return ctx.getString(R.string.lbl_sys_dns_no_lp);
            List<String> servers = new ArrayList<>();
            for (InetAddress a : lp.getDnsServers()) {
                servers.add(a.getHostAddress());
            }
            StringBuilder sb = new StringBuilder();
            sb.append(ctx.getString(R.string.lbl_sys_dns, servers.isEmpty() ? "—" : join(servers, ", ")));
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                boolean priv = lp.isPrivateDnsActive();
                String host = lp.getPrivateDnsServerName();
                String privStr = priv
                        ? (host != null && !host.isEmpty() ? host : ctx.getString(R.string.lbl_private_dns_auto))
                        : ctx.getString(R.string.lbl_private_dns_off);
                sb.append("\n").append(ctx.getString(R.string.lbl_private_dns, privStr));
            }
            return sb.toString();
        } catch (Exception e) {
            Log.w(TAG, "Failed to read system DNS info", e);
            return ctx.getString(R.string.lbl_sys_dns_failed);
        }
    }

    static String formatUtcOffset(int offsetMillis) {
        int totalMinutes = offsetMillis / 60000;
        String sign = totalMinutes >= 0 ? "+" : "-";
        int absMinutes = Math.abs(totalMinutes);
        int hours = absMinutes / 60;
        int minutes = absMinutes % 60;
        if (minutes == 0) {
            return "UTC" + sign + hours;
        }
        return String.format(Locale.US, "UTC%s%d:%02d", sign, hours, minutes);
    }

    static boolean isMainlandChinaTimezone(String id) {
        if (id == null) return false;
        return "Asia/Shanghai".equalsIgnoreCase(id)
                || "Asia/Chongqing".equalsIgnoreCase(id)
                || "Asia/Chungking".equalsIgnoreCase(id)
                || "Asia/Harbin".equalsIgnoreCase(id)
                || "Asia/Urumqi".equalsIgnoreCase(id)
                || "Asia/Kashgar".equalsIgnoreCase(id)
                || "PRC".equalsIgnoreCase(id);
    }

    private static PackageInfo getPackageWithCerts(PackageManager pm, String pkg) {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                return pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES);
            } else {
                @SuppressWarnings("deprecation")
                PackageInfo legacy = pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES);
                return legacy;
            }
        } catch (PackageManager.NameNotFoundException e) {
            return null;
        } catch (Exception e) {
            Log.w(TAG, "Failed to get package certs for " + pkg, e);
            return null;
        }
    }

    private static List<String> detectRootTraces(Context context) {
        List<String> found = new ArrayList<>();
        String[] paths = {
                "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su",
                "/data/local/su", "/data/local/bin/su", "/vendor/bin/su",
                "/sbin/.magisk", "/data/adb/magisk", "/data/adb/ksu", "/data/adb/ap"
        };
        for (String p : paths) {
            if (new File(p).exists()) found.add(p);
        }
        String[] pkgs = {
                "com.topjohnwu.magisk", "me.weishu.kernelsu",
                "me.bmax.apatch", "org.lsposed.manager"
        };
        for (String pkg : pkgs) {
            if (getInstalledVersion(context, pkg) != null) found.add(pkg);
        }
        return found;
    }

    private static byte[] extractFirstCertBytes(PackageInfo info) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            SigningInfo si = info.signingInfo;
            if (si != null) {
                Signature[] sigs = si.hasMultipleSigners()
                        ? si.getApkContentsSigners()
                        : si.getSigningCertificateHistory();
                if (sigs != null && sigs.length > 0) return sigs[0].toByteArray();
            }
        } else {
            @SuppressWarnings("deprecation")
            Signature[] sigs = info.signatures;
            if (sigs != null && sigs.length > 0) return sigs[0].toByteArray();
        }
        return null;
    }

    private static String getInstallerSource(PackageManager pm, String pkg) {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                InstallSourceInfo src = pm.getInstallSourceInfo(pkg);
                if (src != null) {
                    String ins = src.getInstallingPackageName();
                    if (ins != null && !ins.isEmpty()) return ins;
                    String init = src.getInitiatingPackageName();
                    if (init != null && !init.isEmpty()) return init;
                }
            } else {
                @SuppressWarnings("deprecation")
                String legacy = pm.getInstallerPackageName(pkg);
                if (legacy != null && !legacy.isEmpty()) return legacy;
            }
        } catch (Exception e) {
            Log.w(TAG, "Failed to get install source for " + pkg, e);
        }
        return null;
    }

    private static String getInstalledVersion(Context context, String pkg) {
        try {
            PackageInfo pi = context.getPackageManager().getPackageInfo(pkg, 0);
            if (pi.versionName != null) return pi.versionName;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                return String.valueOf(pi.getLongVersionCode());
            }
            @SuppressWarnings("deprecation")
            int legacyCode = pi.versionCode;
            return String.valueOf(legacyCode);
        } catch (PackageManager.NameNotFoundException e) {
            return null;
        } catch (Exception e) {
            Log.w(TAG, "Failed to query package " + pkg, e);
            return null;
        }
    }

    private static String getSystemProp(String key) {
        try {
            @SuppressLint("PrivateApi")
            Class<?> sp = Class.forName("android.os.SystemProperties");
            Method get = sp.getMethod("get", String.class, String.class);
            Object val = get.invoke(null, key, "");
            return val != null ? val.toString().trim() : "";
        } catch (Exception e) {
            Log.d(TAG, "SystemProperties.get failed for " + key + ": " + e.getMessage());
            return "";
        }
    }

    private static String digestHex(byte[] data, String algo, boolean colon) {
        try {
            MessageDigest md = MessageDigest.getInstance(algo);
            byte[] bytes = md.digest(data);
            StringBuilder sb = new StringBuilder(bytes.length * (colon ? 3 : 2));
            for (int i = 0; i < bytes.length; i++) {
                if (colon && i > 0) sb.append(':');
                sb.append(String.format(Locale.US, "%02X", bytes[i] & 0xFF));
            }
            return sb.toString();
        } catch (Exception e) {
            Log.w(TAG, "Digest failed for " + algo, e);
            return "ERR";
        }
    }

    private static String emptyDash(String s) {
        return (s == null || s.trim().isEmpty()) ? "—" : s.trim();
    }

    private static String join(List<String> list, String sep) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) sb.append(sep);
            sb.append(list.get(i));
        }
        return sb.toString();
    }
}
