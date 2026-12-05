package ghidradwarfforge;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.util.Base64;

/** The versioned text prefix and binary size limit of a saved Ghidra evidence record. */
record SavedEvidenceFormat(String prefix, String description, int byteLimit) {
    String encode(ByteArrayOutputStream payload) {
        checkSize(payload.size());
        return prefix + Base64.getEncoder().encodeToString(payload.toByteArray());
    }

    DataInputStream open(String value) {
        long encodedLimit = ((byteLimit + 2L) / 3) * 4;
        if (value == null || !value.startsWith(prefix) || value.length() - prefix.length() > encodedLimit) {
            throw new IllegalArgumentException("unsupported or oversized " + description);
        }
        byte[] payload = Base64.getDecoder().decode(value.substring(prefix.length()));
        // Different payload sizes can occupy the same number of Base64 characters.
        checkSize(payload.length);
        return new DataInputStream(new ByteArrayInputStream(payload));
    }

    private void checkSize(int size) {
        if (size > byteLimit) throw new IllegalArgumentException("oversized " + description);
    }
}
