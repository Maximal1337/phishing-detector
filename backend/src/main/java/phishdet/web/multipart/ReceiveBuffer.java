package phishdet.web.multipart;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * The decoder's buffer, as Python's bytearray: bytes are added at the end and removed from the front. {@link #chars()}
 * shows the bytes as characters 0-255 (ISO-8859-1), so a java.util.regex pattern on it works as Python's bytes
 * pattern works on the bytearray.
 */
final class ReceiveBuffer {

    private byte[] bytes = new byte[0];
    private int length;

    int length() {
        return length;
    }

    /**
     * bytearray.extend(data). The array grows by doubling from the first 64 KiB read, so for the decoder's 500,000
     * bytes it is at most 524,288 bytes.
     */
    void append(byte[] data) {
        if (length + data.length > bytes.length) {
            bytes = Arrays.copyOf(bytes, Math.max(length + data.length, bytes.length * 2));
        }
        System.arraycopy(data, 0, bytes, length, data.length);
        length += data.length;
    }

    /** del buffer[:count]. */
    void deleteFirst(int count) {
        System.arraycopy(bytes, count, bytes, 0, length - count);
        length -= count;
    }

    /** bytes(buffer[from:to]). */
    byte[] copy(int from, int to) {
        return Arrays.copyOfRange(bytes, from, to);
    }

    /**
     * buffer.find(needle): the first index, or -1. Knuth-Morris-Pratt, so the time stays linear in the buffer whatever
     * the boundary is, as Python's find does.
     */
    int indexOf(byte[] needle) {
        if (needle.length == 0) {
            return 0;
        }
        // fallback[k]: the length of the longest proper prefix of needle[0..k] that is also its suffix.
        int[] fallback = new int[needle.length];
        for (int k = 1, matched = 0; k < needle.length; k++) {
            while (matched > 0 && needle[k] != needle[matched]) {
                matched = fallback[matched - 1];
            }
            if (needle[k] == needle[matched]) {
                matched++;
            }
            fallback[k] = matched;
        }
        for (int i = 0, matched = 0; i < length; i++) {
            while (matched > 0 && bytes[i] != needle[matched]) {
                matched = fallback[matched - 1];
            }
            if (bytes[i] == needle[matched]) {
                matched++;
            }
            if (matched == needle.length) {
                return i - needle.length + 1;
            }
        }
        return -1;
    }

    /** buffer[from:].rindex(b): the last index of b counted from {@code from}, or -1. */
    int lastIndexOf(byte b, int from) {
        for (int i = length - 1; i >= from; i--) {
            if (bytes[i] == b) {
                return i - from;
            }
        }
        return -1;
    }

    /** The bytes as characters 0-255, for a regex. Valid until the buffer changes. */
    CharSequence chars() {
        return new Latin1(bytes, 0, length);
    }

    private static final class Latin1 implements CharSequence {
        private final byte[] bytes;
        private final int offset;
        private final int length;

        Latin1(byte[] bytes, int offset, int length) {
            this.bytes = bytes;
            this.offset = offset;
            this.length = length;
        }

        @Override
        public int length() {
            return length;
        }

        @Override
        public char charAt(int index) {
            return (char) (bytes[offset + index] & 0xff);
        }

        @Override
        public CharSequence subSequence(int start, int end) {
            return new Latin1(bytes, offset + start, end - start);
        }

        @Override
        public String toString() {
            return new String(bytes, offset, length, StandardCharsets.ISO_8859_1);
        }
    }
}
