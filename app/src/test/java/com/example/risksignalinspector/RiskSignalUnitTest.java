package com.example.risksignalinspector;

import com.example.risksignalinspector.SignalModels.ExitIpStatus;
import com.example.risksignalinspector.SignalModels.IpResult;

import java.net.InetAddress;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class RiskSignalUnitTest {

    @Test
    public void evaluateExitIpStatus_unfinishedOrNull_isPending() {
        assertEquals(ExitIpStatus.PENDING, SignalCollectors.evaluateExitIpStatus(null));

        IpResult pending = new IpResult();
        pending.finished = false;
        assertEquals(ExitIpStatus.PENDING, SignalCollectors.evaluateExitIpStatus(pending));
    }

    @Test
    public void evaluateExitIpStatus_allFailed_isAllFailed() {
        IpResult r = new IpResult();
        r.finished = true;
        assertEquals(ExitIpStatus.ALL_FAILED, SignalCollectors.evaluateExitIpStatus(r));
    }

    @Test
    public void evaluateExitIpStatus_httpFailedButDnsSucceededNonCn_isPartialFailed() {
        IpResult r = new IpResult();
        r.finished = true;
        r.dnsSuccess = true;
        r.dnsIp = "1.1.1.1";
        r.dnsCountryCode = "US";
        assertEquals(ExitIpStatus.PARTIAL_FAILED, SignalCollectors.evaluateExitIpStatus(r));
    }

    @Test
    public void evaluateExitIpStatus_anyCnLeak_isLeak() {
        IpResult r = new IpResult();
        r.finished = true;
        r.success = true;
        r.ip = "1.2.3.4";
        r.countryCode = "US";
        r.dnsSuccess = true;
        r.dnsIp = "114.114.114.114";
        r.dnsCountryCode = "CN";

        assertEquals(ExitIpStatus.LEAK, SignalCollectors.evaluateExitIpStatus(r));
    }

    @Test
    public void evaluateExitIpStatus_cleanNonCn_isOk() {
        IpResult r = new IpResult();
        r.finished = true;
        r.success = true;
        r.ip = "8.8.8.8";
        r.countryCode = "US";

        assertEquals(ExitIpStatus.OK, SignalCollectors.evaluateExitIpStatus(r));
    }

    @Test
    public void formatUtcOffset_handlesWholeAndFractionalOffsets() {
        assertEquals("UTC+8", SignalCollectors.formatUtcOffset(8 * 3600_000));
        assertEquals("UTC+0", SignalCollectors.formatUtcOffset(0));
        assertEquals("UTC-5", SignalCollectors.formatUtcOffset(-5 * 3600_000));
        assertEquals("UTC+5:30", SignalCollectors.formatUtcOffset((5 * 60 + 30) * 60_000));
        assertEquals("UTC+5:45", SignalCollectors.formatUtcOffset((5 * 60 + 45) * 60_000));
        assertEquals("UTC-3:30", SignalCollectors.formatUtcOffset(-(3 * 60 + 30) * 60_000));
    }

    @Test
    public void isMainlandChinaTimezone_matchesKnownIds() {
        assertTrue(SignalCollectors.isMainlandChinaTimezone("Asia/Shanghai"));
        assertTrue(SignalCollectors.isMainlandChinaTimezone("PRC"));
        assertFalse(SignalCollectors.isMainlandChinaTimezone("Asia/Tokyo"));
        assertFalse(SignalCollectors.isMainlandChinaTimezone(null));
    }

    @Test
    public void parseStunResponse_xorMappedIpv4_succeeds() {
        byte[] txId = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
        byte[] pkt = new byte[32];
        pkt[0] = 0x01;
        pkt[1] = 0x01;
        pkt[2] = 0x00;
        pkt[3] = 0x0C;
        pkt[4] = 0x21;
        pkt[5] = 0x12;
        pkt[6] = (byte) 0xA4;
        pkt[7] = 0x42;
        System.arraycopy(txId, 0, pkt, 8, 12);
        pkt[20] = 0x00;
        pkt[21] = 0x20;
        pkt[22] = 0x00;
        pkt[23] = 0x08;
        pkt[24] = 0x00;
        pkt[25] = 0x01;
        pkt[28] = (byte) (203 ^ 0x21);
        pkt[29] = (byte) (0 ^ 0x12);
        pkt[30] = (byte) (113 ^ 0xA4);
        pkt[31] = (byte) (5 ^ 0x42);

        assertEquals("203.0.113.5", ExitIpChecker.parseStunResponse(pkt, pkt.length, txId));
    }

    @Test
    public void parseStunResponse_rejectsMismatchedTxIdOrInvalidType() {
        byte[] txId = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
        byte[] wrongTxId = {9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9};
        byte[] pkt = new byte[32];
        pkt[0] = 0x01;
        pkt[1] = 0x01;
        pkt[4] = 0x21;
        pkt[5] = 0x12;
        pkt[6] = (byte) 0xA4;
        pkt[7] = 0x42;
        System.arraycopy(txId, 0, pkt, 8, 12);
        pkt[20] = 0x00;
        pkt[21] = 0x20;
        pkt[22] = 0x00;
        pkt[23] = 0x08;
        pkt[25] = 0x01;
        pkt[28] = (byte) (1 ^ 0x21);
        pkt[29] = (byte) (1 ^ 0x12);
        pkt[30] = (byte) (1 ^ 0xA4);
        pkt[31] = (byte) (1 ^ 0x42);

        assertNull(ExitIpChecker.parseStunResponse(pkt, pkt.length, wrongTxId));

        pkt[1] = 0x11;
        assertNull(ExitIpChecker.parseStunResponse(pkt, pkt.length, txId));

        assertNull(ExitIpChecker.parseStunResponse(pkt, 10, txId));
    }

    @Test
    public void isMainlandChinaIpv6_matchesMajorCnIspsOnly() throws Exception {
        assertTrue(SignalCollectors.isMainlandChinaIpv6(InetAddress.getByName("240e:3b1:1234::1").getAddress()));
        assertTrue(SignalCollectors.isMainlandChinaIpv6(InetAddress.getByName("2409:8a1e:5678::1").getAddress()));
        assertTrue(SignalCollectors.isMainlandChinaIpv6(InetAddress.getByName("2408:8207:9999::1").getAddress()));
        assertTrue(SignalCollectors.isMainlandChinaIpv6(InetAddress.getByName("2001:da8:200::1").getAddress()));
        assertFalse(SignalCollectors.isMainlandChinaIpv6(InetAddress.getByName("2606:4700:4700::1111").getAddress()));
        assertFalse(SignalCollectors.isMainlandChinaIpv6(InetAddress.getByName("fe80::1").getAddress()));
        assertFalse(SignalCollectors.isMainlandChinaIpv6(InetAddress.getByName("fd00::1").getAddress()));
    }

    @Test
    public void evaluateExitIpStatus_localNicCnIpv6TriggersLeak() {
        IpResult r = new IpResult();
        r.finished = true;
        r.success = true;
        r.ip = "8.8.8.8";
        r.countryCode = "US";
        assertEquals(ExitIpStatus.LEAK, SignalCollectors.evaluateExitIpStatus(r, true));
    }
}
