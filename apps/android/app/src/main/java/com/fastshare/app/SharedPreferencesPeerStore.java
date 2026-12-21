package com.fastshare.app;

import android.content.Context;
import android.content.SharedPreferences;

/**
 * App-private SharedPreferences backing for {@link TrustedPeers}. Uses
 * {@link SharedPreferences.Editor#apply()} so saving never blocks the UI
 * thread on disk I/O; the in-memory value is updated synchronously.
 */
final class SharedPreferencesPeerStore implements TrustedPeers.Store {
    static final String PREFS_NAME = "fastshare_trusted_peers";

    private final SharedPreferences preferences;

    SharedPreferencesPeerStore(Context context) {
        this.preferences = context.getApplicationContext()
                .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
    }

    @Override
    public String get(String key) {
        try {
            return preferences.getString(key, null);
        } catch (ClassCastException error) {
            return null;
        }
    }

    @Override
    public void put(String key, String value) {
        SharedPreferences.Editor editor = preferences.edit();
        if (value == null) {
            editor.remove(key);
        } else {
            editor.putString(key, value);
        }
        editor.apply();
    }
}
