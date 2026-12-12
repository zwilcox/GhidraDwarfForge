package ghidradwarfforge.pdb;

import java.util.List;

/** Encoders for the CodeView type and id records the writer emits. */
final class TypeRecords {
    static final int LF_MODIFIER = 0x1001;
    static final int LF_POINTER = 0x1002;
    static final int LF_PROCEDURE = 0x1008;
    static final int LF_ARGLIST = 0x1201;
    static final int LF_FIELDLIST = 0x1203;
    static final int LF_BITFIELD = 0x1205;
    static final int LF_INDEX = 0x1404;
    static final int LF_ENUMERATE = 0x1502;
    static final int LF_ARRAY = 0x1503;
    static final int LF_CLASS = 0x1504;
    static final int LF_STRUCTURE = 0x1505;
    static final int LF_UNION = 0x1506;
    static final int LF_ENUM = 0x1507;
    static final int LF_MEMBER = 0x150d;
    static final int LF_INTERFACE = 0x1519;
    static final int LF_FUNC_ID = 0x1601;
    static final int LF_BUILDINFO = 0x1603;
    static final int LF_STRING_ID = 0x1605;

    static final int LF_CHAR = 0x8000;
    static final int LF_SHORT = 0x8001;
    static final int LF_USHORT = 0x8002;
    static final int LF_LONG = 0x8003;
    static final int LF_ULONG = 0x8004;
    static final int LF_QUADWORD = 0x8009;
    static final int LF_UQUADWORD = 0x800a;

    /** The longest record, including its length field, that readers accept. */
    static final int MAX_RECORD = 0xFF00;
    static final int CONTINUATION = 8;
    static final int PROPERTY_FORWARD_REFERENCE = 0x80;
    static final int PROPERTY_SCOPED = 0x100;
    /** The record carries a unique name after its name; forward references resolve by it. */
    static final int PROPERTY_UNIQUE_NAME = 0x200;
    /** Nothing can derive from the type; clang and MSVC mark every union definition so. */
    static final int PROPERTY_SEALED = 0x400;
    static final int ACCESS_PUBLIC = 3;

    private TypeRecords() {
    }

    /**
     * A record: length, kind and fields, padded to 4 bytes with {@code LF_PAD} bytes.
     *
     * @throws IllegalArgumentException if the record would be longer than {@link #MAX_RECORD},
     *     whose length readers could not represent or would reject
     */
    static byte[] record(int kind, LittleEndianOutput fields) {
        byte[] body = fields.toByteArray();
        long padded = (4L + body.length + 3) & ~3L;
        if (padded > MAX_RECORD) {
            throw new IllegalArgumentException(String.format("a type record of kind 0x%04x is %d bytes, over the limit of %d",
                kind, padded, MAX_RECORD));
        }
        var output = new LittleEndianOutput().u16((int) padded - 2).u16(kind).bytes(body);
        return pad(output, (int) padded);
    }

    /** {@code LF_PAD} bytes count down to the next 4-byte boundary: F3 F2 F1. */
    private static byte[] pad(LittleEndianOutput output, int length) {
        while (output.size() < length) {
            output.u8(0xF0 + length - output.size());
        }
        return output.toByteArray();
    }

    private static byte[] member(LittleEndianOutput fields) {
        return pad(fields, (fields.size() + 3) & ~3);
    }

    /** A numeric leaf for an unsigned value: the value itself below 0x8000, otherwise a sized leaf. */
    static LittleEndianOutput unsigned(LittleEndianOutput output, long value) {
        if (value >= 0 && value < 0x8000) {
            return output.u16((int) value);
        }
        if (value >= 0 && value <= 0xFFFF) {
            return output.u16(LF_USHORT).u16((int) value);
        }
        if (value >= 0 && value <= 0xFFFF_FFFFL) {
            return output.u16(LF_ULONG).u32(value);
        }
        return output.u16(LF_UQUADWORD).u32(value).u32(value >>> 32);
    }

    /** A numeric leaf for a signed value, using the smallest signed leaf that holds a negative one. */
    static LittleEndianOutput signed(LittleEndianOutput output, long value) {
        if (value >= 0) {
            return unsigned(output, value);
        }
        if (value >= Byte.MIN_VALUE) {
            return output.u16(LF_CHAR).u8((int) value);
        }
        if (value >= Short.MIN_VALUE) {
            return output.u16(LF_SHORT).u16((int) value);
        }
        if (value >= Integer.MIN_VALUE) {
            return output.u16(LF_LONG).u32(value);
        }
        return output.u16(LF_QUADWORD).u32(value).u32(value >>> 32);
    }

    static byte[] modifier(int type, int modifiers) {
        return record(LF_MODIFIER, new LittleEndianOutput().u32(type).u16(modifiers));
    }

    static byte[] pointer(int target, int attributes) {
        return record(LF_POINTER, new LittleEndianOutput().u32(target).u32(attributes));
    }

    static byte[] array(int element, int indexType, long size) {
        return record(LF_ARRAY, unsigned(new LittleEndianOutput().u32(element).u32(indexType), size).cString(""));
    }

    static byte[] bitfield(int type, int length, int position) {
        return record(LF_BITFIELD, new LittleEndianOutput().u32(type).u8(length).u8(position));
    }

    static byte[] argumentList(List<Integer> arguments) {
        var fields = new LittleEndianOutput().u32(arguments.size());
        arguments.forEach(fields::u32);
        return record(LF_ARGLIST, fields);
    }

    static byte[] procedure(int returnType, int convention, int parameters, int argumentList) {
        return record(LF_PROCEDURE, new LittleEndianOutput().u32(returnType).u8(convention).u8(0).u16(parameters)
            .u32(argumentList));
    }

    /** A structure or union record; a forward reference has no field list and size 0. */
    static byte[] aggregate(boolean union, int count, int properties, int fieldList, long size, String name) {
        return aggregate(union, count, properties, fieldList, size, name, null);
    }

    /** A structure or union; a non-null {@code uniqueName} follows the name and sets its property. */
    static byte[] aggregate(boolean union, int count, int properties, int fieldList, long size, String name,
            String uniqueName) {
        int flags = uniqueName == null ? properties : properties | PROPERTY_UNIQUE_NAME;
        var fields = new LittleEndianOutput().u16(Math.min(count, 0xFFFF)).u16(flags).u32(fieldList);
        if (!union) {
            fields.u32(0).u32(0);
        }
        unsigned(fields, size).cString(name);
        if (uniqueName != null) {
            fields.cString(uniqueName);
        }
        return record(union ? LF_UNION : LF_STRUCTURE, fields);
    }

    static byte[] enumeration(int count, int properties, int underlying, int fieldList, String name) {
        return record(LF_ENUM, new LittleEndianOutput().u16(Math.min(count, 0xFFFF)).u16(properties).u32(underlying)
            .u32(fieldList).cString(name));
    }

    static byte[] dataMember(String name, int type, long offset) {
        return member(unsigned(new LittleEndianOutput().u16(LF_MEMBER).u16(ACCESS_PUBLIC).u32(type), offset)
            .cString(name));
    }

    /** An enumerator whose value is read as signed or, for an unsigned enumeration, as unsigned. */
    static byte[] enumerator(String name, long value, boolean isSigned) {
        var output = new LittleEndianOutput().u16(LF_ENUMERATE).u16(ACCESS_PUBLIC);
        return member((isSigned ? signed(output, value) : unsigned(output, value)).cString(name));
    }

    static byte[] continuation(int next) {
        return new LittleEndianOutput().u16(LF_INDEX).u16(0).u32(next).toByteArray();
    }

    /** A field list segment: the members, then {@code LF_INDEX} to the next segment if there is one. */
    static byte[] fieldList(List<byte[]> members, int next) {
        var fields = new LittleEndianOutput();
        members.forEach(fields::bytes);
        if (next != 0) {
            fields.bytes(continuation(next));
        }
        return record(LF_FIELDLIST, fields);
    }

    static byte[] functionId(int type, String name) {
        return record(LF_FUNC_ID, new LittleEndianOutput().u32(0).u32(type).cString(name));
    }

    static byte[] stringId(String value) {
        return record(LF_STRING_ID, new LittleEndianOutput().u32(0).cString(value));
    }

    static byte[] buildInfo(List<Integer> strings) {
        var fields = new LittleEndianOutput().u16(strings.size());
        strings.forEach(fields::u32);
        return record(LF_BUILDINFO, fields);
    }
}
