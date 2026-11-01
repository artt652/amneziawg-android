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
}
