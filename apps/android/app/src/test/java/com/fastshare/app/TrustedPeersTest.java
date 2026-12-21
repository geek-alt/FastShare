package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Offline tests for the explicit remembered-device store and its serialization. */
public class TrustedPeersTest {
    private static final String PIN_A =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private static final String PIN_B =
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private static final String PIN_C =
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    private static final class MemoryStore implements TrustedPeers.Store {
        final Map<String, String> values = new HashMap<>();

        @Override
        public String get(String key) {
            return values.get(key);
        }

        @Override
        public void put(String key, String value) {
            values.put(key, value);
        }
    }

    @Test
    public void remembersPinNameAndAddressAndSelectsByPin() {
        MemoryStore store = new MemoryStore();
        TrustedPeers peers = new TrustedPeers(store);
        assertTrue(peers.all().isEmpty());

        TrustedPeers.Peer saved = peers.remember(PIN_A.toUpperCase(java.util.Locale.US),
                "  Work   PC  ", "192.168.1.20:9450", 1000L);
        assertNotNull(saved);
        assertEquals(PIN_A, saved.pin);
        assertEquals("Work PC", saved.name);
        assertEquals("192.168.1.20:9450", saved.address);
        assertEquals(1000L, saved.addedAtMs);
        assertEquals(1000L, saved.lastUsedMs);
        assertEquals("aaaaaaaa\u2026aaaaaaaa", saved.shortPin());

        TrustedPeers.Peer found = peers.find(PIN_A.toUpperCase(java.util.Locale.US));
        assertNotNull(found);
        assertEquals("Work PC", found.name);
        assertNull(peers.find("not-a-pin"));
        assertTrue(store.values.containsKey(TrustedPeers.KEY));
    }

    @Test
    public void updatesExistingEntryByPinAndKeepsOldAddressWhenNewIsEmpty() {
        TrustedPeers peers = new TrustedPeers(new MemoryStore());
        peers.remember(PIN_A, "Work PC", "192.168.1.20:9450", 1000L);
        TrustedPeers.Peer renamed = peers.remember(PIN_A, "Office PC", "", 2000L);
        assertNotNull(renamed);
        assertEquals(1, peers.size());
        assertEquals("Office PC", renamed.name);
        assertEquals("192.168.1.20:9450", renamed.address);
        assertEquals(1000L, renamed.addedAtMs);
        assertEquals(2000L, renamed.lastUsedMs);

        TrustedPeers.Peer moved = peers.remember(PIN_A, "Office PC", "10.0.0.9:9440", 1500L);
        assertEquals("10.0.0.9:9440", moved.address);
        assertEquals(2000L, moved.lastUsedMs);
    }

    @Test
    public void touchRenamesForgetsAndOrdersByRecentUse() {
        TrustedPeers peers = new TrustedPeers(new MemoryStore());
        peers.remember(PIN_A, "Alpha", "192.168.1.10:9440", 1000L);
        peers.remember(PIN_B, "Beta", "", 2000L);
        peers.remember(PIN_C, "Gamma", "[2001:db8::5]:9440", 3000L);

        List<TrustedPeers.Peer> ordered = peers.all();
        assertEquals(PIN_C, ordered.get(0).pin);
        assertEquals(PIN_B, ordered.get(1).pin);
        assertEquals(PIN_A, ordered.get(2).pin);

        TrustedPeers.Peer touched = peers.touch(PIN_A, "192.168.1.11:9450", 4000L);
        assertNotNull(touched);
        assertEquals("192.168.1.11:9450", touched.address);
        assertEquals(4000L, touched.lastUsedMs);
        assertEquals(PIN_A, peers.all().get(0).pin);

        TrustedPeers.Peer kept = peers.touch(PIN_C, "", 4500L);
        assertEquals("[2001:db8::5]:9440", kept.address);
        assertNull(peers.touch("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "10.0.0.1:9440", 5000L));

        TrustedPeers.Peer renamed = peers.rename(PIN_B, "  Beta   Laptop ");
        assertEquals("Beta Laptop", renamed.name);
        assertNull(peers.rename(PIN_B, "   "));
        assertNull(peers.rename(PIN_B, "" + (char) 7));
        assertNull(peers.rename(PIN_A + "0", "Other"));

        assertTrue(peers.forget(PIN_B));
        assertFalse(peers.forget(PIN_B));
        assertNull(peers.find(PIN_B));
        assertEquals(2, peers.size());
    }

    @Test
    public void rejectsInvalidInputsInsteadOfGuessing() {
        TrustedPeers peers = new TrustedPeers(new MemoryStore());
        assertNull(peers.remember(null, "PC", "", 1L));
        assertNull(peers.remember(PIN_A.substring(1), "PC", "", 1L));
        assertNull(peers.remember(PIN_A + "0", "PC", "", 1L));
        assertNull(peers.remember(PIN_A, "", "", 1L));
        assertNull(peers.remember(PIN_A, "   \n\t ", "", 1L));
        assertNull(peers.remember(PIN_A, "" + (char) 1, "", 1L));
        assertEquals("bad", peers.friendlyName(((char) 1) + "bad", null));
        assertNull(peers.remember(PIN_A, "PC", "not-an-address", 1L));
        assertNull(peers.remember(PIN_A, "PC", "192.168.1.20:99999", 1L));
        assertNull(peers.remember(PIN_A, "PC", "host name:9440", 1L));
        assertEquals(0, peers.size());
    }

    @Test
    public void friendlyNamesAreBoundedCleanedAndFallBackSafely() {
        assertNull(TrustedPeers.friendlyName(null, null));
        assertNull(TrustedPeers.friendlyName(" \t\n ", null));
        assertEquals("Paired PC", TrustedPeers.friendlyName(" " + (char) 0 + " ", "Paired PC"));
        assertEquals("a b", TrustedPeers.friendlyName("  a\t\n b  ", null));

        StringBuilder longInput = new StringBuilder();
        for (int i = 0; i < 80; i++) {
            longInput.append('x');
        }
        String bounded = TrustedPeers.friendlyName(longInput.toString(), null);
        assertEquals(TrustedPeers.MAX_NAME_CHARS, bounded.length());

        String emoji = new String(Character.toChars(0x1F600));
        StringBuilder manyEmoji = new StringBuilder();
        for (int i = 0; i < 60; i++) {
            manyEmoji.append(emoji);
        }
        String boundedEmoji = TrustedPeers.friendlyName(manyEmoji.toString(), null);
        assertEquals(TrustedPeers.MAX_NAME_CHARS, boundedEmoji.codePointCount(0, boundedEmoji.length()));
        assertEquals(TrustedPeers.MAX_NAME_CHARS * 2, boundedEmoji.length());

        assertEquals("Invite Name", TrustedPeers.invitationName("Invite Name", "192.168.1.20", "Paired PC"));
        assertEquals("192.168.1.20", TrustedPeers.invitationName("  ", "192.168.1.20", "Paired PC"));
        assertEquals("Paired PC", TrustedPeers.invitationName(null, null, "Paired PC"));
    }

    @Test
    public void survivesReloadWithEscapedNamesAndCorruptLines() {
        MemoryStore store = new MemoryStore();
        TrustedPeers first = new TrustedPeers(store);
        String trickyName = "PC \\ back\\slash";
        assertNotNull(first.remember(PIN_A, trickyName, "192.168.1.20:9450", 1000L));
        assertNotNull(first.remember(PIN_B, "Laptop", "", 2000L));

        TrustedPeers reloaded = new TrustedPeers(store);
        assertEquals(2, reloaded.size());
        TrustedPeers.Peer restored = reloaded.find(PIN_A);
        assertNotNull(restored);
        assertEquals(trickyName, restored.name);
        assertEquals("192.168.1.20:9450", restored.address);
        assertEquals(1000L, restored.addedAtMs);
        assertEquals("", reloaded.find(PIN_B).address);

        // Corrupt entries between valid ones are skipped without losing valid peers.
        String data = store.values.get(TrustedPeers.KEY);
        store.values.put(TrustedPeers.KEY, data
                + "\nnot-a-peer\n"
                + "zzzz\tBad\t\t5\t5\n"
                + PIN_C + "\tGamma\tbad address\t5\t5\n"
                + PIN_C + "\tGamma\t10.0.0.3:9440\t-1\t5");
        TrustedPeers cleaned = new TrustedPeers(store);
        assertEquals(2, cleaned.size());
        assertNull(cleaned.find(PIN_C));

        store.values.put(TrustedPeers.KEY, "v2\n" + data.substring(3));
        assertEquals(0, new TrustedPeers(store).size());
        store.values.put(TrustedPeers.KEY, "garbage without header");
        assertEquals(0, new TrustedPeers(store).size());
    }

    @Test
    public void storeFailuresDoNotBreakInMemoryUse() {
        TrustedPeers.Store failing = new TrustedPeers.Store() {
            @Override
            public String get(String key) {
                throw new IllegalStateException("unavailable");
            }

            @Override
            public void put(String key, String value) {
                throw new IllegalStateException("unavailable");
            }
        };
        TrustedPeers peers = new TrustedPeers(failing);
        assertTrue(peers.all().isEmpty());
        TrustedPeers.Peer saved = peers.remember(PIN_A, "Work PC", "192.168.1.20:9450", 1000L);
        assertNotNull(saved);
        assertNotNull(peers.find(PIN_A));
    }

    @Test
    public void boundsTheStoreByEvictingTheLeastRecentlyUsedPeer() {
        TrustedPeers peers = new TrustedPeers(new MemoryStore());
        for (int i = 0; i < TrustedPeers.MAX_PEERS + 3; i++) {
            String pin = String.format("%064x", i + 1);
            assertNotNull(peers.remember(pin, "Peer " + i, "", 1000L + i));
        }
        assertEquals(TrustedPeers.MAX_PEERS, peers.size());
        assertNull(peers.find(String.format("%064x", 1)));
        assertNull(peers.find(String.format("%064x", 3)));
        assertNotNull(peers.find(String.format("%064x", 4)));
        assertNotNull(peers.find(String.format("%064x", TrustedPeers.MAX_PEERS + 3)));
    }
}
