/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.amnezia.awg.config;

import org.amnezia.awg.config.BadConfigException.Location;
import org.amnezia.awg.config.BadConfigException.Reason;
import org.amnezia.awg.config.BadConfigException.Section;
import org.amnezia.awg.util.NonNullForAll;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import androidx.annotation.Nullable;

/**
 * Represents the contents of a awg-quick configuration file, made up of one or more "Interface"
 * sections (combined together), and zero or more "Peer" sections (treated individually).
 * <p>
 * Instances of this class are immutable.
 */
@NonNullForAll
public final class Config {
    private final Interface interfaze;
    private final List<Peer> peers;

    private Config(final Builder builder) {
        interfaze = Objects.requireNonNull(builder.interfaze, "An [Interface] section is required");
        // Defensively copy to ensure immutability even if the Builder is reused.
        peers = Collections.unmodifiableList(new ArrayList<>(builder.peers));
    }

    /**
     * Parses an series of "Interface" and "Peer" sections into a {@code Config}. Throws
     * {@link BadConfigException} if the input is not well-formed or contains data that cannot
     * be parsed.
     *
     * @param stream a stream of UTF-8 text that is interpreted as an AmneziaWG configuration
     * @return a {@code Config} instance representing the supplied configuration
     */
    public static Config parse(final InputStream stream)
            throws IOException, BadConfigException {
        return parse(new BufferedReader(new InputStreamReader(stream)));
    }

    /**
     * Parses an series of "Interface" and "Peer" sections into a {@code Config}. Throws
     * {@link BadConfigException} if the input is not well-formed or contains data that cannot
     * be parsed.
     *
     * @param reader a BufferedReader of UTF-8 text that is interpreted as an AmneziaWG configuration
     * @return a {@code Config} instance representing the supplied configuration
     */
    public static Config parse(final BufferedReader reader)
            throws IOException, BadConfigException {
        final Builder builder = new Builder();
        final List<String> interfaceLines = new ArrayList<>();
        final List<List<String>> peerSections = new ArrayList<>();
        // Sections of a wg-obfuscator client config ([main] etc.) pasted into the same file.
        final List<String> obfsNames = new ArrayList<>();
        final List<List<String>> obfsSections = new ArrayList<>();
        @Nullable List<String> current = null;
        boolean seenInterfaceSection = false;
        @Nullable String line;
        while ((line = reader.readLine()) != null) {
            line = normalizeLine(line);
            final int commentIndex = line.indexOf('#');
            if (commentIndex != -1)
                line = line.substring(0, commentIndex);
            line = line.trim();
            if (line.isEmpty())
                continue;
            if (line.startsWith("[")) {
                if ("[Interface]".equalsIgnoreCase(line)) {
                    current = interfaceLines;
                    seenInterfaceSection = true;
                } else if ("[Peer]".equalsIgnoreCase(line)) {
                    current = new ArrayList<>();
                    peerSections.add(current);
                } else if (line.endsWith("]") && line.length() > 2) {
                    current = new ArrayList<>();
                    obfsNames.add(line);
                    obfsSections.add(current);
                } else {
                    throw new BadConfigException(Section.CONFIG, Location.TOP_LEVEL,
                            Reason.UNKNOWN_SECTION, line);
                }
            } else if (current != null) {
                current.add(line);
            } else {
                throw new BadConfigException(Section.CONFIG, Location.TOP_LEVEL,
                        Reason.UNKNOWN_SECTION, line);
            }
        }
        // Any extra section must look like wg-obfuscator, otherwise keep the old error.
        final List<Map<String, String>> obfsConfigs = new ArrayList<>();
        for (int i = 0; i < obfsSections.size(); i++) {
            final Map<String, String> m = parseObfuscatorSection(obfsSections.get(i));
            if (m == null)
                throw new BadConfigException(Section.CONFIG, Location.TOP_LEVEL,
                        Reason.UNKNOWN_SECTION, obfsNames.get(i));
            obfsConfigs.add(m);
        }
        if (!seenInterfaceSection)
            throw new BadConfigException(Section.CONFIG, Location.TOP_LEVEL,
                    Reason.MISSING_SECTION, null);
        if (!obfsConfigs.isEmpty())
            applyObfuscator(obfsConfigs, interfaceLines, peerSections);
        for (final List<String> peer : peerSections)
            builder.parsePeer(peer);
        // Combine all [Interface] sections in the file.
        builder.parseInterface(interfaceLines);
        return builder.build();
    }

    /**
     * Removes characters that QR scanners and copy-paste sometimes add and that are invisible to
     * the user: BOM, zero-width spaces and joiners, word joiner; turns non-breaking spaces into
     * plain spaces.
     */
    static String normalizeLine(final String line) {
        final StringBuilder sb = new StringBuilder(line.length());
        for (int i = 0; i < line.length(); i++) {
            final char ch = line.charAt(i);
            switch (ch) {
                case '\uFEFF': case '\u200B': case '\u200C': case '\u200D': case '\u2060':
                    break;
                case '\u00A0': case '\u2007': case '\u202F':
                    sb.append(' ');
                    break;
                default:
                    sb.append(ch);
            }
        }
        return sb.toString();
    }

    private static final Set<String> OBFUSCATOR_KEYS = new HashSet<>(Arrays.asList(
            "source-if", "source", "source-lport", "target-if", "target", "target-lport", "key",
            "masking", "static-bindings", "max-clients", "idle-timeout", "in-timeout", "max-dummy",
            "fwmark", "allow-clean", "verbose", "log-file", "log-timestamps", "resolve-interval"));

    /**
     * Reads a wg-obfuscator config section. Returns {@code null} when the section has keys that
     * wg-obfuscator does not know, or lacks the target and key it needs.
     */
    @Nullable
    private static Map<String, String> parseObfuscatorSection(final List<String> lines) {
        final Map<String, String> m = new HashMap<>();
        for (final String l : lines) {
            final int eq = l.indexOf('=');
            if (eq < 0)
                return null;
            final String k = l.substring(0, eq).trim().toLowerCase(Locale.ROOT);
            if (!OBFUSCATOR_KEYS.contains(k))
                return null;
            m.put(k, l.substring(eq + 1).trim());
        }
        return m.containsKey("target") && m.containsKey("key") ? m : null;
    }

    private static boolean hasKey(final List<String> lines, final String key) {
        for (final String l : lines) {
            final int eq = l.indexOf('=');
            if (eq > 0 && l.substring(0, eq).trim().equalsIgnoreCase(key))
                return true;
        }
        return false;
    }

    /**
     * Folds a wg-obfuscator client config into the tunnel: its key, masking and max-dummy become
     * the Obfuscator* attributes, and a peer endpoint pointing at the local obfuscator
     * (127.0.0.1:source-lport) is replaced by the obfuscator server from "target".
     */
    private static void applyObfuscator(final List<Map<String, String>> obfs,
                                        final List<String> interfaceLines,
                                        final List<List<String>> peerSections) {
        Map<String, String> chosen = obfs.get(0);
        for (final Map<String, String> m : obfs) {
            final String port = m.get("source-lport");
            if (port == null)
                continue;
            for (final List<String> peer : peerSections)
                for (final String l : peer)
                    if (isLoopbackEndpoint(l, port))
                        chosen = m;
        }
        if (!hasKey(interfaceLines, "ObfuscatorKey")) {
            interfaceLines.add("ObfuscatorKey = " + chosen.get("key"));
            final String masking = chosen.get("masking");
            if (masking != null && !hasKey(interfaceLines, "ObfuscatorMasking"))
                interfaceLines.add("ObfuscatorMasking = " + masking);
            final String maxDummy = chosen.get("max-dummy");
            if (maxDummy != null && !hasKey(interfaceLines, "ObfuscatorMaxDummy"))
                interfaceLines.add("ObfuscatorMaxDummy = " + maxDummy);
        }
        final String port = chosen.get("source-lport");
        for (final List<String> peer : peerSections) {
            for (int i = 0; i < peer.size(); i++) {
                final String l = peer.get(i);
                if (port == null ? isLoopbackEndpoint(l, null) : isLoopbackEndpoint(l, port))
                    peer.set(i, "Endpoint = " + chosen.get("target"));
            }
        }
    }

    /**
     * Recognizes a standalone wg-obfuscator client config, as WireGuard Obfuscator Easy shows it in
     * its second QR code: a single section such as [main] with target, key, masking, and no
     * [Interface] or [Peer]. Returns its settings, or {@code null} for anything else.
     */
    @Nullable
    public static Map<String, String> parseStandaloneObfuscator(final String text) {
        final List<String> lines = new ArrayList<>();
        boolean inSection = false;
        for (String line : text.split("\\r\\n|\\r|\\n")) {
            line = normalizeLine(line);
            final int commentIndex = line.indexOf('#');
            if (commentIndex != -1)
                line = line.substring(0, commentIndex);
            line = line.trim();
            if (line.isEmpty())
                continue;
            if (line.startsWith("[")) {
                if (inSection || "[Interface]".equalsIgnoreCase(line) || "[Peer]".equalsIgnoreCase(line)
                        || !line.endsWith("]"))
                    return null;
                inSection = true;
            } else if (inSection) {
                lines.add(line);
            } else {
                return null;
            }
        }
        return inSection ? parseObfuscatorSection(lines) : null;
    }

    /**
     * True when a peer of the config sends to a local obfuscator (127.0.0.1 or localhost), on the
     * given port if it is not {@code null}.
     */
    public static boolean pointsAtLocalObfuscator(final Config config, @Nullable final String port) {
        for (final Peer peer : config.getPeers()) {
            if (!peer.getEndpoint().isPresent())
                continue;
            final InetEndpoint ep = peer.getEndpoint().get();
            final String host = ep.getHost();
            final boolean loopback = host.equals("127.0.0.1") || host.equalsIgnoreCase("localhost");
            if (loopback && (port == null || String.valueOf(ep.getPort()).equals(port.trim())))
                return true;
        }
        return false;
    }

    /** True for "Endpoint = 127.0.0.1:port" (or localhost), optionally for a given port. */
    private static boolean isLoopbackEndpoint(final String line, @Nullable final String port) {
        final int eq = line.indexOf('=');
        if (eq < 0 || !line.substring(0, eq).trim().equalsIgnoreCase("Endpoint"))
            return false;
        final String v = line.substring(eq + 1).trim();
        final int colon = v.lastIndexOf(':');
        if (colon < 0)
            return false;
        final String host = v.substring(0, colon);
        final boolean loopback = host.equals("127.0.0.1") || host.equalsIgnoreCase("localhost");
        return loopback && (port == null || v.substring(colon + 1).equals(port.trim()));
    }

    @Override
    public boolean equals(final Object obj) {
        if (!(obj instanceof Config))
            return false;
        final Config other = (Config) obj;
        return interfaze.equals(other.interfaze) && peers.equals(other.peers);
    }

    /**
     * Returns the interface section of the configuration.
     *
     * @return the interface configuration
     */
    public Interface getInterface() {
        return interfaze;
    }

    /**
     * Returns a list of the configuration's peer sections.
     *
     * @return a list of {@link Peer}s
     */
    public List<Peer> getPeers() {
        return peers;
    }

    @Override
    public int hashCode() {
        return 31 * interfaze.hashCode() + peers.hashCode();
    }

    /**
     * Converts the {@code Config} into a string suitable for debugging purposes. The {@code Config}
     * is identified by its interface's public key and the number of peers it has.
     *
     * @return a concise single-line identifier for the {@code Config}
     */
    @Override
    public String toString() {
        return "(Config " + interfaze + " (" + peers.size() + " peers))";
    }

    /**
     * Converts the {@code Config} into a string suitable for use as a {@code awg-quick}
     * configuration file.
     *
     * @return the {@code Config} represented as one [Interface] and zero or more [Peer] sections
     */
    public String toAwgQuickString() {
        final StringBuilder sb = new StringBuilder();
        sb.append("[Interface]\n").append(interfaze.toAwgQuickString());
        for (final Peer peer : peers)
            sb.append("\n[Peer]\n").append(peer.toAwgQuickString());
        return sb.toString();
    }

    /**
     * Serializes the {@code Config} for use with the AmneziaWG cross-platform userspace API.
     *
     * @return the {@code Config} represented as a series of "key=value" lines
     */
    public String toAwgUserspaceString() {
        final StringBuilder sb = new StringBuilder();
        sb.append(interfaze.toAwgUserspaceString());
        sb.append("replace_peers=true\n");
        for (final Peer peer : peers)
            sb.append(peer.toAwgUserspaceString());
        return sb.toString();
    }

    @SuppressWarnings("UnusedReturnValue")
    public static final class Builder {
        // Defaults to an empty set.
        private final ArrayList<Peer> peers = new ArrayList<>();
        // No default; must be provided before building.
        @Nullable private Interface interfaze;

        public Builder addPeer(final Peer peer) {
            peers.add(peer);
            return this;
        }

        public Builder addPeers(final Collection<Peer> peers) {
            this.peers.addAll(peers);
            return this;
        }

        public Config build() {
            if (interfaze == null)
                throw new IllegalArgumentException("An [Interface] section is required");
            return new Config(this);
        }

        public Builder parseInterface(final Iterable<? extends CharSequence> lines)
                throws BadConfigException {
            return setInterface(Interface.parse(lines));
        }

        public Builder parsePeer(final Iterable<? extends CharSequence> lines)
                throws BadConfigException {
            return addPeer(Peer.parse(lines));
        }

        public Builder setInterface(final Interface interfaze) {
            this.interfaze = interfaze;
            return this;
        }
    }
}
