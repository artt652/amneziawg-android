/*
 * SPDX-License-Identifier: Apache-2.0
 */

package org.amnezia.awg.config;

import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class ObfuscatorConfigTest {
    private static final String PEER = "[Peer]\n"
            + "PublicKey = vBN7qyUTb5lJtWYJ8LhbPio1Z4RcyBPGnqFBGn6O6Qg=\n"
            + "AllowedIPs = 0.0.0.0/0\n"
            + "Endpoint = 203.0.113.5:17379\n";
    private static final String IFACE = "[Interface]\n"
            + "PrivateKey = TFlmmEUC7V7VtiDYLKsbP5rySTKLIZq1yn8lMqK83wo=\n"
            + "Address = 10.8.0.6/24\n";

    private static Config parse(final String text) throws IOException, BadConfigException {
        return Config.parse(new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    public void parsesAndRoundTrips() throws Exception {
        final Config c = parse(IFACE + "ObfuscatorKey = jnD1j4zRQjv9Unsh7xZfZVTZ\n"
                + "ObfuscatorMasking = stun\nObfuscatorMaxDummy = 0\n" + PEER);
        assertEquals("jnD1j4zRQjv9Unsh7xZfZVTZ", c.getInterface().getObfuscatorKey().get());
        assertEquals("STUN", c.getInterface().getObfuscatorMasking().get());
        assertEquals(Integer.valueOf(0), c.getInterface().getObfuscatorMaxDummy().get());

        final String quick = c.toAwgQuickString();
        assertTrue(quick.contains("ObfuscatorKey = jnD1j4zRQjv9Unsh7xZfZVTZ\n"));
        // Interface.equals() does not survive a round trip upstream (KeyPair has no equals),
        // so compare the obfuscator fields themselves.
        final Interface back = parse(quick).getInterface();
        assertEquals(c.getInterface().getObfuscatorKey(), back.getObfuscatorKey());
        assertEquals(c.getInterface().getObfuscatorMasking(), back.getObfuscatorMasking());
        assertEquals(c.getInterface().getObfuscatorMaxDummy(), back.getObfuscatorMaxDummy());

        final String uapi = c.toAwgUserspaceString();
        assertTrue(uapi.contains("obfuscator_key=jnD1j4zRQjv9Unsh7xZfZVTZ\n"));
        assertTrue(uapi.contains("obfuscator_masking=STUN\n"));
        assertTrue(uapi.contains("obfuscator_max_dummy=0\n"));
    }

    @Test
    public void absentMeansDisabled() throws Exception {
        final Config c = parse(IFACE + PEER);
        assertFalse(c.getInterface().getObfuscatorKey().isPresent());
        assertFalse(c.toAwgUserspaceString().contains("obfuscator_"));
    }

    @Test
    public void neutralAwgValuesAreAllowed() throws Exception {
        final Config c = parse(IFACE + "Jc = 0\nS1 = 0\nS2 = 0\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n"
                + "ObfuscatorKey = abc\n" + PEER);
        assertTrue(c.getInterface().getObfuscatorKey().isPresent());
    }

    @Test
    public void awgObfuscationConflicts() throws Exception {
        for (final String awg : new String[]{"Jc = 4", "S1 = 30", "H1 = 1811016522", "I1 = <b 0x01>"}) {
            try {
                parse(IFACE + awg + "\nObfuscatorKey = abc\n" + PEER);
                fail("expected a conflict with " + awg);
            } catch (final BadConfigException e) {
                assertEquals(BadConfigException.Location.OBFUSCATOR_KEY, e.getLocation());
            }
        }
    }

    @Test
    public void rejectsBadValues() throws Exception {
        for (final String bad : new String[]{"ObfuscatorMasking = QUIC", "ObfuscatorMaxDummy = 2000",
                "ObfuscatorMaxDummy = x"}) {
            try {
                parse(IFACE + "ObfuscatorKey = abc\n" + bad + "\n" + PEER);
                fail("expected failure for " + bad);
            } catch (final BadConfigException expected) {
                // ok
            }
        }
        try {
            new Interface.Builder().setObfuscatorKey("has=equals");
            fail("key with '=' must be rejected");
        } catch (final BadConfigException expected) {
            assertEquals(BadConfigException.Location.OBFUSCATOR_KEY, expected.getLocation());
        }
    }

    private static final String OBFS_MAIN = "[main]\n"
            + "source-lport = 13255\n"
            + "target = 91.1.2.3:17379\n"
            + "key = jnD1j4zRQjv9\n"
            + "masking = STUN\n"
            + "verbose = INFO\n";

    @Test
    public void mergesObfuscatorSection() throws Exception {
        final String wg = IFACE + "[Peer]\nPublicKey = vBN7qyUTb5lJtWYJ8LhbPio1Z4RcyBPGnqFBGn6O6Qg=\n"
                + "AllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:13255\n";
        for (final String text : new String[]{wg + OBFS_MAIN, OBFS_MAIN + wg}) {
            final Config c = parse(text);
            assertEquals("jnD1j4zRQjv9", c.getInterface().getObfuscatorKey().get());
            assertEquals("STUN", c.getInterface().getObfuscatorMasking().get());
            assertEquals("91.1.2.3:17379", c.getPeers().get(0).getEndpoint().get().toString());
        }
    }

    @Test
    public void keepsRemoteEndpoint() throws Exception {
        final Config c = parse(IFACE + PEER + OBFS_MAIN);
        assertEquals("jnD1j4zRQjv9", c.getInterface().getObfuscatorKey().get());
        assertEquals("203.0.113.5:17379", c.getPeers().get(0).getEndpoint().get().toString());
    }

    @Test
    public void unknownSectionStillFails() throws Exception {
        try {
            parse(IFACE + PEER + "[Foo]\nbar = 1\n");
            fail("unknown section must fail");
        } catch (final BadConfigException e) {
            assertEquals(BadConfigException.Reason.UNKNOWN_SECTION, e.getReason());
        }
    }

    @Test
    public void obfuscatorOnlyNeedsInterface() throws Exception {
        try {
            parse(OBFS_MAIN);
            fail("a bare obfuscator config is not a tunnel");
        } catch (final BadConfigException e) {
            assertEquals(BadConfigException.Reason.MISSING_SECTION, e.getReason());
        }
    }

    // Same shape as the two QR codes of WireGuard Obfuscator Easy (keys replaced).
    private static final String EASY_WG = "[Interface]\n"
            + "PrivateKey = TFlmmEUC7V7VtiDYLKsbP5rySTKLIZq1yn8lMqK83wo=\n"
            + "Address = 10.6.13.4/32\n\n"
            + "[Peer]\n"
            + "PublicKey = vBN7qyUTb5lJtWYJ8LhbPio1Z4RcyBPGnqFBGn6O6Qg=\n"
            + "AllowedIPs = 0.0.0.0/2, 64.0.0.0/4, 80.0.0.0/5, 91.245.226.60/32, 91.245.226.62/31, 128.0.0.0/1\n"
            + "Endpoint = 127.0.0.1:13255\n"
            + "PersistentKeepalive = 25\n";
    private static final String EASY_OBFS = "[main]\n"
            + "source-lport = 13255\n"
            + "target = 91.245.226.61:17379\n"
            + "key = jnD1j4zRQjv9Unsh7xZfZVTZUHEMO0olJAMqUfpLwIKpSnB4O1RssWAgnMDxlFl6\n"
            + "masking = STUN\n"
            + "verbose = INFO\n";

    @Test
    public void easyTwoQrCodes() throws Exception {
        assertEquals(null, Config.parseStandaloneObfuscator(EASY_WG));
        final java.util.Map<String, String> obfs = Config.parseStandaloneObfuscator(EASY_OBFS);
        assertEquals("13255", obfs.get("source-lport"));
        assertEquals("91.245.226.61:17379", obfs.get("target"));

        final Config wg = parse(EASY_WG);
        assertTrue(Config.pointsAtLocalObfuscator(wg, "13255"));
        assertFalse(Config.pointsAtLocalObfuscator(wg, "9999"));

        // What the app does after the second QR code: append it to the saved tunnel.
        final Config merged = parse(wg.toAwgQuickString() + "\n" + EASY_OBFS);
        assertEquals("jnD1j4zRQjv9Unsh7xZfZVTZUHEMO0olJAMqUfpLwIKpSnB4O1RssWAgnMDxlFl6",
                merged.getInterface().getObfuscatorKey().get());
        assertEquals("STUN", merged.getInterface().getObfuscatorMasking().get());
        assertEquals("91.245.226.61:17379", merged.getPeers().get(0).getEndpoint().get().toString());
        assertFalse(Config.pointsAtLocalObfuscator(merged, null));
    }

    @Test
    public void invisibleCharactersFromScanners() throws Exception {
        final String bom = "\uFEFF" + EASY_WG.replace("Address =", "Address\u00A0=");
        final Config c = parse(bom);
        assertTrue(Config.pointsAtLocalObfuscator(c, "13255"));
        assertEquals("13255", Config.parseStandaloneObfuscator("\uFEFF\u200B" + EASY_OBFS).get("source-lport"));
    }
}
