package com.fastshare.app;

import java.util.Collection;
import java.util.List;
import java.util.Locale;

/**
 * Minimal, dependency-free JSON object builder for the debug wireless
 * diagnostics JSONL stream.
 *
 * <p>Root cause fixed here: nested objects used to be embedded by copying the
 * child's open buffer before the child had emitted its closing brace, so every
 * nested object (for example {@code permissions} or {@code capabilities}) was
 * left unterminated. This builder closes a child exactly once when it is
 * embedded through {@link #put(String, DiagJson)} or
 * {@link #putArray(String, List)}, and {@link #done()} is idempotent. After an
 * object is closed, further mutation throws {@link IllegalStateException}
 * instead of silently corrupting output.
 *
 * <p>Deliberately pure Java (no Android imports) so the exact same class can be
 * compiled and exercised by JVM regression tests.
 */
final class DiagJson {
    private final StringBuilder sb = new StringBuilder(384);
    private boolean first = true;
    private boolean closed;

    DiagJson() {
        sb.append('{');
    }

    private void key(String k) {
        if (closed) {
            throw new IllegalStateException("JSON object already closed");
        }
        if (!first) {
            sb.append(',');
        }
        first = false;
        sb.append('"').append(escape(k)).append("\":");
    }

    DiagJson put(String k, String v) {
        key(k);
        if (v == null) {
            sb.append("null");
        } else {
            sb.append('"').append(escape(v)).append('"');
        }
        return this;
    }

    DiagJson put(String k, long v) {
        key(k);
        sb.append(v);
        return this;
    }

    DiagJson put(String k, int v) {
        key(k);
        sb.append(v);
        return this;
    }

    DiagJson put(String k, boolean v) {
        key(k);
        sb.append(v);
        return this;
    }

    DiagJson put(String k, double v) {
        key(k);
        if (Double.isNaN(v) || Double.isInfinite(v)) {
            sb.append("\"UNKNOWN(non_finite)\"");
        } else if (v == Math.rint(v) && Math.abs(v) < 1e15) {
            sb.append((long) v);
        } else {
            sb.append(v);
        }
        return this;
    }

    /**
     * Embeds a nested object. The child is finalized (closed) here, so the
     * parent always receives a complete JSON object.
     */
    DiagJson put(String k, DiagJson v) {
        key(k);
        if (v == null) {
            sb.append("null");
        } else {
            sb.append(v.done());
        }
        return this;
    }

    DiagJson putStrings(String k, List<String> values) {
        key(k);
        sb.append('[');
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append('"').append(escape(values.get(i))).append('"');
        }
        sb.append(']');
        return this;
    }

    DiagJson putInts(String k, Collection<Integer> values) {
        key(k);
        sb.append('[');
        boolean f = true;
        for (Integer v : values) {
            if (!f) {
                sb.append(',');
            }
            f = false;
            sb.append(v);
        }
        sb.append(']');
        return this;
    }

    /**
     * Embeds an array of objects. Every item is finalized (closed) here, so
     * array elements can never be emitted with missing closing braces.
     */
    DiagJson putArray(String k, List<DiagJson> values) {
        key(k);
        sb.append('[');
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            DiagJson item = values.get(i);
            sb.append(item == null ? "null" : item.done());
        }
        sb.append(']');
        return this;
    }

    /**
     * Closes this object if needed and returns the complete JSON text.
     * Idempotent: repeated calls never append extra closing braces.
     */
    String done() {
        if (!closed) {
            sb.append('}');
            closed = true;
        }
        return sb.toString();
    }

    private static String escape(String s) {
        StringBuilder out = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"') {
                out.append("\\\"");
            } else if (c == '\\') {
                out.append("\\\\");
            } else if (c == '\n') {
                out.append("\\n");
            } else if (c == '\r') {
                out.append("\\r");
            } else if (c == '\t') {
                out.append("\\t");
            } else if (c < 0x20) {
                out.append(String.format(Locale.US, "\\u%04x", (int) c));
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }
}
