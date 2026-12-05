package ghidradwarfforge.encoding;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

import java.io.ByteArrayOutputStream;
import java.util.HexFormat;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class Leb128Test {
    @ParameterizedTest
    @CsvSource({
        "0,00", "127,7f", "128,8001", "624485,e58e26",
        "9223372036854775807,ffffffffffffffff7f",
        "-9223372036854775808,80808080808080808001", "-1,ffffffffffffffffff01"
    })
    void unsignedBits(long bits, String expected) {
        var output = new ByteArrayOutputStream();
        Leb128.writeUlebBits(output, bits);
        assertArrayEquals(HexFormat.of().parseHex(expected), output.toByteArray());
    }

    @ParameterizedTest
    @CsvSource({
        "0,00", "-1,7f", "63,3f", "64,c000", "-64,40", "-65,bf7f", "-624485,9bf159",
        "9223372036854775807,ffffffffffffffffff00", "-9223372036854775808,8080808080808080807f"
    })
    void signed(long value, String expected) {
        var output = new ByteArrayOutputStream();
        Leb128.writeSleb(output, value);
        assertArrayEquals(HexFormat.of().parseHex(expected), output.toByteArray());
    }
}
