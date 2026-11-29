package com.example.risksignalinspector;

import android.content.Context;

import java.util.ArrayList;
import java.util.List;

public final class SignalModels {

    public enum Level {
        OK(0xFF246A46, 0xFFE6F3EC),
        WARN(0xFF9A5B13, 0xFFFBF0DD),
        ALERT(0xFFB03A2E, 0xFFFCEAE6),
        NEUTRAL(0xFF6B6860, 0xFFECEAE2);

        public final int textColor;
        public final int bgColor;

        Level(int textColor, int bgColor) {
            this.textColor = textColor;
            this.bgColor = bgColor;
        }
    }

    public enum ExitIpStatus {
        PENDING,
        LEAK,
        ALL_FAILED,
        PARTIAL_FAILED,
        OK
    }

    public static final class SimpleRow {
        public final String title;
        public final String statusText;
        public final String brief;
        public final Level level;
        public final int iconRes;

        public SimpleRow(String title, String statusText, String brief, Level level, int iconRes) {
            this.title = title;
            this.statusText = statusText;
            this.brief = brief;
            this.level = level;
            this.iconRes = iconRes;
        }
    }

    public static final class DetailEntry {
        public final String title;
        public final String content;
        public final boolean monospace;

        public DetailEntry(String title, String content, boolean monospace) {
            this.title = title;
            this.content = content;
            this.monospace = monospace;
        }
    }

    public static final class IpResult {
        public boolean finished = false;
        public boolean success = false;
        public boolean isMainlandChina = false;
        public String ip = "";
        public String countryCode = "";
        public String countryName = "";
        public String region = "";
        public String city = "";
        public String isp = "";
        public String timezoneId = "";

        // IPv6 出口检测
        public boolean ipv6Success = false;
        public String ipv6Ip = "";
        public String ipv6CountryCode = "";

        // UDP (WebRTC / STUN) 出口检测
        public boolean udpSuccess = false;
        public String udpIp = "";
        public String udpCountryCode = "";
        public String udpOverseasIp = "";
        public String udpOverseasServer = "";
        public String udpFallbackIp = "";
        public String udpFallbackServer = "";

        // DNS 出口检测
        public boolean dnsSuccess = false;
        public String dnsIp = "";
        public String dnsCountryCode = "";

        public boolean hasIpv6CnLeak() {
            return ipv6Success && "CN".equalsIgnoreCase(ipv6CountryCode);
        }

        public boolean hasUdpCnLeak() {
            return udpSuccess && "CN".equalsIgnoreCase(udpCountryCode);
        }

        public boolean hasDnsCnLeak() {
            return dnsSuccess && "CN".equalsIgnoreCase(dnsCountryCode);
        }

        public boolean hasAnyCnLeak() {
            return isMainlandChina || hasIpv6CnLeak() || hasUdpCnLeak() || hasDnsCnLeak();
        }

        public boolean isAllFailed() {
            return !success && !ipv6Success && !udpSuccess && !dnsSuccess;
        }

        public String briefLines(Context ctx) {
            if (!finished) return ctx.getString(R.string.ip_checking_brief);
            StringBuilder sb = new StringBuilder();
            if (success) {
                sb.append("HTTP: ").append(ip).append(" (").append(countryCode);
                if (!city.isEmpty()) sb.append(" · ").append(city);
                else if (!countryName.isEmpty() && !countryName.equalsIgnoreCase(countryCode)) {
                    sb.append(" · ").append(countryName);
                }
                sb.append(")");
            } else {
                sb.append(ctx.getString(R.string.ip_http_failed));
            }

            sb.append("\nIPv6: ");
            if (ipv6Success) {
                sb.append(ipv6Ip);
                if (!ipv6CountryCode.isEmpty()) sb.append(" (").append(ipv6CountryCode).append(")");
                if (hasIpv6CnLeak()) sb.append(ctx.getString(R.string.ip_cn_leak_tag));
            } else {
                sb.append(ctx.getString(R.string.ip_no_v6));
            }

            sb.append("\nWebRTC: ");
            if (udpSuccess) {
                sb.append(udpIp);
                if (!udpCountryCode.isEmpty()) sb.append(" (").append(udpCountryCode).append(")");
                if (success && udpIp.equals(ip)) sb.append(ctx.getString(R.string.ip_match_tag));
                else if (hasUdpCnLeak()) sb.append(ctx.getString(R.string.ip_cn_leak_tag));
            } else {
                sb.append(ctx.getString(R.string.ip_udp_blocked));
            }

            sb.append("\nDNS: ");
            if (dnsSuccess) {
                sb.append(dnsIp);
                if (!dnsCountryCode.isEmpty()) sb.append(" (").append(dnsCountryCode).append(")");
                if (hasDnsCnLeak()) sb.append(ctx.getString(R.string.ip_cn_leak_tag));
            } else {
                sb.append(ctx.getString(R.string.ip_dns_failed));
            }
            return sb.toString();
        }

        public String detailText(Context ctx) {
            if (!finished) return ctx.getString(R.string.ip_checking_short);
            boolean isZh = ctx.getResources().getConfiguration().getLocales().get(0).getLanguage().startsWith("zh");
            StringBuilder sb = new StringBuilder();
            if (success) {
                sb.append(isZh ? "HTTP/TCP 出口 IP: " : "HTTP/TCP Exit IP: ").append(ip)
                  .append(isZh ? "\n国家/地区: " : "\nLocation: ").append(countryCode).append(" ").append(countryName)
                  .append(region.isEmpty() ? "" : " / " + region)
                  .append(city.isEmpty() ? "" : " / " + city)
                  .append(isZh ? "\nIP 对应时区: " : "\nIP Timezone: ").append(timezoneId.isEmpty() ? "—" : timezoneId)
                  .append(isZh ? "\n运营商/ASN: " : "\nISP / ASN: ").append(isp.isEmpty() ? "—" : isp);
            } else {
                sb.append(isZh ? "HTTP/TCP 查询失败: " : "HTTP/TCP Failed: ")
                  .append(ctx.getString(R.string.ip_http_connect_err));
            }

            sb.append(isZh ? "\n\nIPv6 出口: " : "\n\nIPv6 Egress: ");
            if (ipv6Success) {
                sb.append(ipv6Ip).append(ipv6CountryCode.isEmpty() ? "" : " (" + ipv6CountryCode + ")");
            } else {
                sb.append(ctx.getString(R.string.ip_no_v6));
            }

            sb.append(isZh ? "\nWebRTC (STUN 综合): " : "\nWebRTC (STUN): ");
            if (udpSuccess) {
                sb.append(udpIp).append(udpCountryCode.isEmpty() ? "" : " (" + udpCountryCode + ")");
            } else {
                sb.append(ctx.getString(R.string.ip_udp_blocked));
            }

            String overseasDetail = !udpOverseasIp.isEmpty()
                    ? (udpOverseasIp + " (" + udpOverseasServer + ")")
                    : ctx.getString(R.string.ip_overseas_stun_timeout);
            String fallbackDetail = !udpFallbackIp.isEmpty()
                    ? (udpFallbackIp + " (" + udpFallbackServer + ")")
                    : ctx.getString(R.string.ip_fallback_stun_timeout);
            sb.append(isZh ? "\n  • 海外 STUN 实测: " : "\n  • Overseas STUN: ").append(overseasDetail);
            sb.append(isZh ? "\n  • 备用 STUN 实测: " : "\n  • Fallback STUN: ").append(fallbackDetail);

            sb.append(isZh ? "\nDNS 出口解析器: " : "\nDNS Resolver Egress: ");
            if (dnsSuccess) {
                sb.append(dnsIp).append(dnsCountryCode.isEmpty() ? "" : " (" + dnsCountryCode + ")");
            } else {
                sb.append(ctx.getString(R.string.ip_dns_failed));
            }
            return sb.toString();
        }
    }

    public static final class AuditSnapshot {
        public final List<SimpleRow> mainRows = new ArrayList<>();
        public final List<DetailEntry> techDetails = new ArrayList<>();
        public boolean claudeInstalled = false;
        public boolean hasCnIpLeak = false;
        public int alertCount = 0;
        public int warnCount = 0;

        public String toSimpleSummaryText(Context ctx) {
            StringBuilder sb = new StringBuilder();
            sb.append(ctx.getString(R.string.report_header)).append("\n");
            for (SimpleRow r : mainRows) {
                sb.append("• ").append(r.title).append(": ").append(r.statusText);
                if (r.brief != null && !r.brief.isEmpty()) {
                    sb.append("\n  ").append(r.brief.replace("\n", "\n  "));
                }
                sb.append("\n");
            }
            return sb.toString();
        }

        public String toFullDetailText(Context ctx, List<String> liveEvents) {
            StringBuilder sb = new StringBuilder();
            sb.append(toSimpleSummaryText(ctx)).append("\n")
              .append(ctx.getString(R.string.report_tech_header)).append("\n");
            for (DetailEntry d : techDetails) {
                sb.append("\n[").append(d.title).append("]\n").append(d.content).append("\n");
            }
            if (liveEvents != null && !liveEvents.isEmpty()) {
                sb.append("\n").append(ctx.getString(R.string.report_events_header)).append("\n");
                for (String ev : liveEvents) {
                    sb.append("- ").append(ev).append("\n");
                }
            }
            return sb.toString();
        }
    }
}
