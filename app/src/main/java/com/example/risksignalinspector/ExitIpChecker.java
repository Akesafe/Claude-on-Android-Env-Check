package com.example.risksignalinspector;

import android.util.Log;

import com.example.risksignalinspector.SignalModels.IpResult;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.HttpURLConnection;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Locale;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

public final class ExitIpChecker {

    private static final String TAG = "ExitIpChecker";
    private static final long OVERALL_DEADLINE_MS = 9500L;
    private static final SecureRandom RANDOM = new SecureRandom();

    private static final String[][] OVERSEAS_STUN_SERVERS = {
            {"stun.cloudflare.com", "3478"},
            {"stun.l.google.com", "19302"},
            {"stun.nextcloud.com", "443"},
            {"stun.sipgate.net", "3478"},
            {"stun.voip.blackberry.com", "3478"}
    };

    private static final String[][] FALLBACK_STUN_SERVERS = {
            {"stun.miwifi.com", "3478"},
            {"stun.qq.com", "3478"}
    };

    // 避免开关 VPN 后底层连接池复用旧 TCP 连接导致拿到切换前的出口 IP
    static {
        System.setProperty("http.keepAlive", "false");
    }

    private static final ExecutorService COORDINATOR_EXECUTOR = Executors.newSingleThreadExecutor(
            daemonFactory("exit-ip-coord-"));
    private static final ExecutorService PROBE_EXECUTOR = Executors.newFixedThreadPool(
            6, daemonFactory("exit-ip-probe-"));

    private ExitIpChecker() {
    }

    public interface Callback {
        void onResult(IpResult result);
    }

    public interface Cancellable {
        void cancel();
    }

    private static final class HttpProbeResult {
        boolean success;
        String ip = "";
        String countryCode = "";
        String countryName = "";
        String region = "";
        String city = "";
        String isp = "";
        String timezoneId = "";
    }

    private static final class StunProbeResult {
        final String ip;
        final String server;

        StunProbeResult(String ip, String server) {
            this.ip = ip;
            this.server = server;
        }
    }

    public static Cancellable checkAsync(final Callback callback) {
        final AtomicBoolean cancelled = new AtomicBoolean(false);
        final Future<?>[] leafFutures = new Future<?>[5];

        final Future<?> coordFuture = COORDINATOR_EXECUTOR.submit(new Runnable() {
            @Override
            public void run() {
                if (cancelled.get()) return;

                long deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(OVERALL_DEADLINE_MS);

                Future<HttpProbeResult> httpFuture = PROBE_EXECUTOR.submit(new Callable<HttpProbeResult>() {
                    @Override
                    public HttpProbeResult call() {
                        return probeHttpExitIp();
                    }
                });
                Future<String> ipv6Future = PROBE_EXECUTOR.submit(new Callable<String>() {
                    @Override
                    public String call() {
                        return queryIpv6Only();
                    }
                });
                Future<StunProbeResult> overseasStunFuture = PROBE_EXECUTOR.submit(new Callable<StunProbeResult>() {
                    @Override
                    public StunProbeResult call() {
                        return probeStunList(OVERSEAS_STUN_SERVERS, 1500);
                    }
                });
                Future<StunProbeResult> fallbackStunFuture = PROBE_EXECUTOR.submit(new Callable<StunProbeResult>() {
                    @Override
                    public StunProbeResult call() {
                        return probeStunList(FALLBACK_STUN_SERVERS, 1800);
                    }
                });
                Future<String> dnsFuture = PROBE_EXECUTOR.submit(new Callable<String>() {
                    @Override
                    public String call() {
                        return queryDnsEgressIp();
                    }
                });

                leafFutures[0] = httpFuture;
                leafFutures[1] = ipv6Future;
                leafFutures[2] = overseasStunFuture;
                leafFutures[3] = fallbackStunFuture;
                leafFutures[4] = dnsFuture;

                HttpProbeResult httpRes = awaitFuture(httpFuture, deadlineNanos);
                String ipv6Ip = awaitFuture(ipv6Future, deadlineNanos);
                StunProbeResult overseasStun = awaitFuture(overseasStunFuture, deadlineNanos);
                StunProbeResult fallbackStun = awaitFuture(fallbackStunFuture, deadlineNanos);
                String dnsIp = awaitFuture(dnsFuture, deadlineNanos);

                if (cancelled.get()) return;

                // 仅在协调线程顺序组装 IpResult，彻底消除跨线程数据竞争与超时后脏写
                IpResult r = new IpResult();

                if (httpRes != null && httpRes.success) {
                    r.success = true;
                    r.ip = httpRes.ip;
                    r.countryCode = httpRes.countryCode;
                    r.countryName = httpRes.countryName;
                    r.region = httpRes.region;
                    r.city = httpRes.city;
                    r.isp = httpRes.isp;
                    r.timezoneId = httpRes.timezoneId;
                    r.isMainlandChina = "CN".equals(r.countryCode);
                }

                if (ipv6Ip != null && !ipv6Ip.isEmpty()) {
                    r.ipv6Success = true;
                    r.ipv6Ip = ipv6Ip;
                }

                if (overseasStun != null) {
                    r.udpOverseasIp = overseasStun.ip;
                    r.udpOverseasServer = overseasStun.server;
                }
                if (fallbackStun != null) {
                    r.udpFallbackIp = fallbackStun.ip;
                    r.udpFallbackServer = fallbackStun.server;
                }

                if (overseasStun != null) {
                    r.udpSuccess = true;
                    r.udpIp = overseasStun.ip;
                } else if (fallbackStun != null) {
                    r.udpSuccess = true;
                    r.udpIp = fallbackStun.ip;
                }

                if (dnsIp != null && !dnsIp.isEmpty()) {
                    r.dnsSuccess = true;
                    r.dnsIp = dnsIp;
                }

                // 统一补查 IPv6 / UDP / DNS 的国家码
                if (!cancelled.get()) {
                    if (r.ipv6Success) {
                        r.ipv6CountryCode = resolveCountryCode(r.ipv6Ip, r);
                    }
                    if (r.udpSuccess) {
                        r.udpCountryCode = resolveCountryCode(r.udpIp, r);
                    }
                    if (r.dnsSuccess) {
                        if (r.udpSuccess && r.dnsIp.equals(r.udpIp) && !r.udpCountryCode.isEmpty()) {
                            r.dnsCountryCode = r.udpCountryCode;
                        } else {
                            r.dnsCountryCode = resolveCountryCode(r.dnsIp, r);
                        }
                    }
                }

                if (cancelled.get()) return;
                r.finished = true;
                callback.onResult(r);
            }
        });

        return new Cancellable() {
            @Override
            public void cancel() {
                cancelled.set(true);
                coordFuture.cancel(true);
                for (Future<?> f : leafFutures) {
                    if (f != null) f.cancel(true);
                }
            }
        };
    }

    private static <T> T awaitFuture(Future<T> future, long deadlineNanos) {
        long remainingMs = Math.max(0L, TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime()));
        try {
            return future.get(remainingMs, TimeUnit.MILLISECONDS);
        } catch (Exception e) {
            future.cancel(true);
            return null;
        }
    }

    private static String resolveCountryCode(String targetIp, IpResult r) {
        if (r.success && targetIp.equals(r.ip) && !r.countryCode.isEmpty()) {
            return r.countryCode;
        }
        return lookupCountryCode(targetIp);
    }

    private static HttpProbeResult probeHttpExitIp() {
        HttpProbeResult res = new HttpProbeResult();
        if (queryIpWhoIs(res)) return res;
        if (Thread.currentThread().isInterrupted()) return res;
        if (queryIpInfo(res)) return res;
        res.success = false;
        return res;
    }

    private static StunProbeResult probeStunList(String[][] servers, int timeoutMs) {
        for (String[] item : servers) {
            if (Thread.currentThread().isInterrupted()) return null;
            String host = item[0];
            int port = Integer.parseInt(item[1]);
            String ip = queryStunIp(host, port, timeoutMs);
            if (ip != null) {
                return new StunProbeResult(ip, host + ":" + port);
            }
        }
        return null;
    }

    private static String queryIpv6Only() {
        try {
            String body = httpGet("https://api6.ipify.org?format=json&_=" + System.currentTimeMillis(), 3500);
            if (body != null) {
                JSONObject obj = new JSONObject(body);
                String ip = obj.optString("ip", "").trim();
                if (ip.contains(":")) return ip;
            }
        } catch (Exception e) {
            Log.d(TAG, "api6.ipify.org failed: " + e.getMessage());
        }
        if (Thread.currentThread().isInterrupted()) return null;
        try {
            String body = httpGet("https://v6.ident.me/?_=" + System.currentTimeMillis(), 3500);
            if (body != null) {
                String ip = body.trim();
                if (ip.contains(":")) return ip;
            }
        } catch (Exception e) {
            Log.d(TAG, "v6.ident.me failed: " + e.getMessage());
        }
        return null;
    }

    private static String queryStunIp(String host, int port, int timeoutMs) {
        DatagramSocket socket = null;
        try {
            InetAddress addr = InetAddress.getByName(host);
            socket = new DatagramSocket();
            socket.setSoTimeout(timeoutMs);

            byte[] req = new byte[20];
            req[0] = 0x00;
            req[1] = 0x01; // Binding Request
            req[2] = 0x00;
            req[3] = 0x00;
            req[4] = 0x21; // RFC 5389 Magic Cookie
            req[5] = 0x12;
            req[6] = (byte) 0xA4;
            req[7] = 0x42;
            byte[] txId = new byte[12];
            RANDOM.nextBytes(txId);
            System.arraycopy(txId, 0, req, 8, 12);

            socket.send(new DatagramPacket(req, req.length, addr, port));

            byte[] buf = new byte[512];
            DatagramPacket resp = new DatagramPacket(buf, buf.length);
            socket.receive(resp);
            return parseStunResponse(buf, resp.getLength(), txId);
        } catch (Exception e) {
            Log.d(TAG, "STUN " + host + ":" + port + " failed: " + e.getMessage());
            return null;
        } finally {
            if (socket != null) {
                socket.close();
            }
        }
    }

    static String parseStunResponse(byte[] buf, int len, byte[] expectedTxId) {
        if (buf == null || len < 20 || len > buf.length) return null;
        if ((buf[0] & 0xFF) != 0x01 || (buf[1] & 0xFF) != 0x01) return null;
        if ((buf[4] & 0xFF) != 0x21 || (buf[5] & 0xFF) != 0x12
                || (buf[6] & 0xFF) != 0xA4 || (buf[7] & 0xFF) != 0x42) {
            return null;
        }
        if (expectedTxId != null) {
            if (expectedTxId.length != 12) return null;
            for (int i = 0; i < 12; i++) {
                if (buf[8 + i] != expectedTxId[i]) return null;
            }
        }

        int pos = 20;
        String fallbackMapped = null;
        while (pos + 4 <= len) {
            int attrType = ((buf[pos] & 0xFF) << 8) | (buf[pos + 1] & 0xFF);
            int attrLen = ((buf[pos + 2] & 0xFF) << 8) | (buf[pos + 3] & 0xFF);
            pos += 4;
            if (pos + attrLen > len) break;

            if (attrType == 0x0020 && attrLen >= 2) {
                int family = buf[pos + 1] & 0xFF;
                if (family == 0x01 && attrLen >= 8) {
                    int b0 = (buf[pos + 4] & 0xFF) ^ 0x21;
                    int b1 = (buf[pos + 5] & 0xFF) ^ 0x12;
                    int b2 = (buf[pos + 6] & 0xFF) ^ 0xA4;
                    int b3 = (buf[pos + 7] & 0xFF) ^ 0x42;
                    return b0 + "." + b1 + "." + b2 + "." + b3;
                } else if (family == 0x02 && attrLen >= 20) {
                    byte[] raw = new byte[16];
                    for (int i = 0; i < 16; i++) {
                        raw[i] = (byte) (buf[pos + 4 + i] ^ buf[4 + i]);
                    }
                    try {
                        return InetAddress.getByAddress(raw).getHostAddress();
                    } catch (Exception ignored) {
                    }
                }
            } else if (attrType == 0x0001 && attrLen >= 2) {
                int family = buf[pos + 1] & 0xFF;
                if (family == 0x01 && attrLen >= 8) {
                    int b0 = buf[pos + 4] & 0xFF;
                    int b1 = buf[pos + 5] & 0xFF;
                    int b2 = buf[pos + 6] & 0xFF;
                    int b3 = buf[pos + 7] & 0xFF;
                    fallbackMapped = b0 + "." + b1 + "." + b2 + "." + b3;
                } else if (family == 0x02 && attrLen >= 20) {
                    byte[] raw = new byte[16];
                    System.arraycopy(buf, pos + 4, raw, 0, 16);
                    try {
                        fallbackMapped = InetAddress.getByAddress(raw).getHostAddress();
                    } catch (Exception ignored) {
                    }
                }
            }
            pos += (attrLen + 3) & ~3;
        }
        return fallbackMapped;
    }

    private static String queryDnsEgressIp() {
        try {
            InetAddress[] addrs = InetAddress.getAllByName("whoami.akamai.net");
            for (InetAddress a : addrs) {
                if (a instanceof Inet4Address) {
                    return a.getHostAddress();
                }
            }
            if (addrs.length > 0) return addrs[0].getHostAddress();
        } catch (Exception e) {
            Log.w(TAG, "DNS egress lookup failed", e);
        }
        return null;
    }

    private static String lookupCountryCode(String ip) {
        if (ip == null || ip.isEmpty()) return "";
        try {
            String body = httpGet("https://ipwho.is/" + ip, 3500);
            if (body != null) {
                JSONObject obj = new JSONObject(body);
                if (obj.optBoolean("success", true)) {
                    String cc = obj.optString("country_code", "").toUpperCase(Locale.US);
                    if (!cc.isEmpty()) return cc;
                }
            }
        } catch (Exception e) {
            Log.d(TAG, "ipwho.is country lookup failed: " + e.getMessage());
        }
        if (Thread.currentThread().isInterrupted()) return "";
        try {
            String body = httpGet("https://ipinfo.io/" + ip + "/json", 3500);
            if (body != null) {
                JSONObject obj = new JSONObject(body);
                return obj.optString("country", "").toUpperCase(Locale.US);
            }
        } catch (Exception e) {
            Log.d(TAG, "ipinfo.io country lookup failed: " + e.getMessage());
        }
        return "";
    }

    private static boolean queryIpWhoIs(HttpProbeResult r) {
        try {
            String body = httpGet("https://ipwho.is/?_=" + System.currentTimeMillis(), 3500);
            if (body == null) return false;
            JSONObject obj = new JSONObject(body);
            if (!obj.optBoolean("success", true)) return false;

            r.ip = obj.optString("ip", "");
            r.countryCode = obj.optString("country_code", "").toUpperCase(Locale.US);
            r.countryName = obj.optString("country", "");
            r.region = obj.optString("region", "");
            r.city = obj.optString("city", "");

            JSONObject tz = obj.optJSONObject("timezone");
            if (tz != null) {
                r.timezoneId = tz.optString("id", "");
            }

            JSONObject conn = obj.optJSONObject("connection");
            if (conn != null) {
                int asn = conn.optInt("asn", 0);
                String isp = conn.optString("isp", "");
                String org = conn.optString("org", "");
                String label = !isp.isEmpty() ? isp : org;
                r.isp = (asn > 0 ? ("AS" + asn + " ") : "") + label;
            }
            r.success = !r.ip.isEmpty();
            return r.success;
        } catch (Exception e) {
            Log.w(TAG, "queryIpWhoIs failed", e);
            return false;
        }
    }

    private static boolean queryIpInfo(HttpProbeResult r) {
        try {
            String body = httpGet("https://ipinfo.io/json?_=" + System.currentTimeMillis(), 3500);
            if (body == null) return false;
            JSONObject obj = new JSONObject(body);
            String ip = obj.optString("ip", "");
            if (ip.isEmpty()) return false;

            r.ip = ip;
            r.countryCode = obj.optString("country", "").toUpperCase(Locale.US);
            r.countryName = r.countryCode;
            r.region = obj.optString("region", "");
            r.city = obj.optString("city", "");
            r.timezoneId = obj.optString("timezone", "");
            r.isp = obj.optString("org", "");
            r.success = true;
            return true;
        } catch (Exception e) {
            Log.w(TAG, "queryIpInfo failed", e);
            return false;
        }
    }

    private static String httpGet(String urlStr, int timeoutMs) {
        HttpURLConnection conn = null;
        try {
            URL url = new URL(urlStr);
            conn = (HttpURLConnection) url.openConnection();
            conn.setUseCaches(false);
            conn.setConnectTimeout(timeoutMs);
            conn.setReadTimeout(timeoutMs);
            conn.setRequestMethod("GET");
            conn.setRequestProperty("Accept", "application/json");
            conn.setRequestProperty("Cache-Control", "no-cache, no-store, must-revalidate");
            conn.setRequestProperty("Pragma", "no-cache");
            conn.setRequestProperty("Connection", "close");
            if (conn.getResponseCode() != 200) return null;
            try (InputStream is = conn.getInputStream();
                 BufferedReader br = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8))) {
                StringBuilder sb = new StringBuilder();
                String line;
                while ((line = br.readLine()) != null) {
                    sb.append(line);
                }
                return sb.toString();
            }
        } catch (Exception e) {
            Log.d(TAG, "httpGet failed for " + urlStr + ": " + e.getMessage());
            return null;
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    private static ThreadFactory daemonFactory(final String prefix) {
        return new ThreadFactory() {
            private final AtomicInteger idx = new AtomicInteger(1);

            @Override
            public Thread newThread(Runnable r) {
                Thread t = new Thread(r, prefix + idx.getAndIncrement());
                t.setDaemon(true);
                return t;
            }
        };
    }
}
