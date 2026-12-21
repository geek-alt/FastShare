package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.Test;

/** Pure tests for remembered-PC auto restore and last-selected pin persistence. */
public class PeerSelectionMemoryTest {
    private static final String PIN_A =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private static final String PIN_B =
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private static final String PIN_C =
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    private static TrustedPeers.Peer peer(String pin, String name) {
        return new TrustedPeers.Peer(pin, name, "192.168.1.20:9440", 100L, 100L);
    }

    private static final class FakeStore implements PeerSelectionMemory.Store {
        final Map<String, String> values = new HashMap<>();

        @Override
        public String get(String key) {
            return values.get(key);
        }

        @Override
        public void put(String key, String value) {
            if (value == null) {
                values.remove(key);
            } else {
                values.put(key, value);
            }
        }
    }

    @Test
    public void singleSavedPeerRestoresEvenWithoutStoredSelection() {
        List<TrustedPeers.Peer> single = Collections.singletonList(peer(PIN_A, "Studio PC"));
        assertEquals(PIN_A, PeerSelectionMemory.chooseInitialPin(single, null));
        assertEquals(PIN_A, PeerSelectionMemory.chooseInitialPin(single, "not-a-pin"));
        assertEquals(PIN_A, PeerSelectionMemory.chooseInitialPin(single, PIN_B));
    }

    @Test
    public void multipleSavedPeersRestoreOnlyExplicitValidLastSelection() {
        List<TrustedPeers.Peer> many = Arrays.asList(peer(PIN_A, "Studio PC"),
                peer(PIN_B, "Office PC"), peer(PIN_C, "Laptop"));
        assertEquals(PIN_B, PeerSelectionMemory.chooseInitialPin(many, PIN_B));
        assertEquals(PIN_C, PeerSelectionMemory.chooseInitialPin(many, PIN_C.toUpperCase()));
        assertNull(PeerSelectionMemory.chooseInitialPin(many, null));
        assertNull(PeerSelectionMemory.chooseInitialPin(many, ""));
        assertNull(PeerSelectionMemory.chooseInitialPin(many, PIN_A.replace('a', 'd')));
        assertNull(PeerSelectionMemory.chooseInitialPin(Collections.emptyList(), PIN_A));
        assertNull(PeerSelectionMemory.chooseInitialPin(null, PIN_A));
    }

    @Test
    public void lastSelectedPinPersistsNormalizedAndClearsWhenManual() {
        FakeStore store = new FakeStore();
        assertNull(PeerSelectionMemory.read(store));
        PeerSelectionMemory.write(store, PIN_A.toUpperCase());
        assertEquals(PIN_A, store.values.get(PeerSelectionMemory.KEY_LAST_SELECTED_PIN));
        assertEquals(PIN_A, PeerSelectionMemory.read(store));
        PeerSelectionMemory.write(store, null);
        assertNull(store.values.get(PeerSelectionMemory.KEY_LAST_SELECTED_PIN));
        assertNull(PeerSelectionMemory.read(store));
        PeerSelectionMemory.write(store, "invalid");
        assertNull(PeerSelectionMemory.read(store));
        assertNull(PeerSelectionMemory.read(null));
        PeerSelectionMemory.write(null, PIN_A);
    }

    @Test
    public void savedTrustedPeerSurvivesRestartAndIsRestoredBySoleOrLastPin() {
        final Map<String, String> backing = new HashMap<>();
        TrustedPeers.Store store = new TrustedPeers.Store() {
            @Override
            public String get(String key) {
                return backing.get(key);
            }

            @Override
            public void put(String key, String value) {
                backing.put(key, value);
            }
        };
        TrustedPeers firstRun = new TrustedPeers(store);
        firstRun.remember(PIN_A, "Studio PC", "192.168.1.20:9440", 1000L);
        // Second saved peer and explicit selection of B.
        firstRun.remember(PIN_B, "Office PC", "192.168.1.21:9440", 2000L);
        TrustedPeers secondRun = new TrustedPeers(store);
        assertEquals(2, secondRun.size());
        assertEquals("Studio PC", secondRun.find(PIN_A).name);
        assertEquals("Office PC", secondRun.find(PIN_B).name);

        FakeStore selection = new FakeStore();
        PeerSelectionMemory.write(selection, PIN_A);
        String stored = PeerSelectionMemory.read(selection);
        assertEquals(PIN_A, PeerSelectionMemory.chooseInitialPin(secondRun.all(), stored));

        // If only one saved peer remains, it restores without any stored choice.
        assertTrue(secondRun.forget(PIN_B));
        TrustedPeers thirdRun = new TrustedPeers(store);
        assertEquals(1, thirdRun.size());
        assertEquals(PIN_A, PeerSelectionMemory.chooseInitialPin(thirdRun.all(), null));
        assertFalse(backing.get(TrustedPeers.KEY).isEmpty());
    }
}
