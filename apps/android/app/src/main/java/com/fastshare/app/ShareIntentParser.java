package com.fastshare.app;

import android.content.ClipData;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;

import java.util.ArrayList;
import java.util.List;

/**
 * Strict parser for the single-file {@link Intent#ACTION_SEND} share target.
 *
 * <p>Only one {@code content://} URI is accepted, supplied either through
 * {@link Intent#EXTRA_STREAM}, a one-item {@link ClipData}, or both referring
 * to the same URI. The sender must also have granted temporary read access.
 * Text shares, {@code file://} URIs, arrays, lists and
 * {@link Intent#ACTION_SEND_MULTIPLE} are rejected.
 */
final class ShareIntentParser {
    private ShareIntentParser() {
    }

    static final class InvalidShareException extends Exception {
        InvalidShareException(String message) {
            super(message);
        }
    }

    static boolean isShareAction(Intent intent) {
        if (intent == null) {
            return false;
        }
        String action = intent.getAction();
        return Intent.ACTION_SEND.equals(action)
                || Intent.ACTION_SEND_MULTIPLE.equals(action);
    }

    static Uri parseSingleContentUri(Intent intent) throws InvalidShareException {
        if (intent == null) {
            throw new InvalidShareException("No share request was provided");
        }
        String action = intent.getAction();
        if (Intent.ACTION_SEND_MULTIPLE.equals(action)) {
            throw new InvalidShareException("Share one file at a time");
        }
        if (!Intent.ACTION_SEND.equals(action)) {
            throw new InvalidShareException("Unsupported share request");
        }
        if ((intent.getFlags() & Intent.FLAG_GRANT_READ_URI_PERMISSION) == 0) {
            throw new InvalidShareException("The sender did not grant read access to the shared file");
        }

        List<String> found = new ArrayList<>(2);
        Bundle extras = intent.getExtras();
        if (extras != null && extras.containsKey(Intent.EXTRA_STREAM)) {
            Object stream = extras.get(Intent.EXTRA_STREAM);
            if (stream instanceof Uri) {
                add(found, (Uri) stream);
            } else if (stream != null) {
                // Parcelable arrays, ArrayList<Uri>, strings and other shapes
                // are deliberately not accepted as a single-file share.
                throw new InvalidShareException("Share exactly one file");
            }
        }

        ClipData clip = intent.getClipData();
        if (clip != null) {
            int count = clip.getItemCount();
            if (count > 1) {
                throw new InvalidShareException("Share one file at a time");
            }
            if (count == 1) {
                Uri clipUri = clip.getItemAt(0).getUri();
                if (clipUri != null) {
                    add(found, clipUri);
                } else if (found.isEmpty()) {
                    throw new InvalidShareException("The shared item has no file");
                }
            }
        }

        if (found.isEmpty()) {
            throw new InvalidShareException("No file was shared; text-only shares are not supported");
        }
        if (found.size() != 1) {
            throw new InvalidShareException("Share exactly one file");
        }

        Uri uri = Uri.parse(found.get(0));
        String scheme = uri.getScheme();
        String authority = uri.getAuthority();
        if (!"content".equalsIgnoreCase(scheme) || authority == null || authority.isEmpty()) {
            throw new InvalidShareException("Only content:// file shares are accepted");
        }
        return uri;
    }

    private static void add(List<String> found, Uri uri) throws InvalidShareException {
        if (uri == null) {
            return;
        }
        String value = uri.toString();
        if (!found.contains(value)) {
            found.add(value);
        }
    }
}
