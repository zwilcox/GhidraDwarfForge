package ghidradwarfforge.output;

/** Filesystem prerequisite for standalone tests that create Unicode paths or require UTF-8 Linux metadata. */
final class UnicodeFileSystemFixture {
    private UnicodeFileSystemFixture() { }

    static boolean available() {
        if (!System.getProperty("os.name").equals("Linux") ||
                System.getProperty("sun.jnu.encoding").equalsIgnoreCase("UTF-8")) {
            return true;
        }
        String message = "Unicode filesystem fixture requires a UTF-8 Linux locale. Run with LC_ALL=C.UTF-8.";
        if ("C.UTF-8".equalsIgnoreCase(System.getenv("LC_ALL"))) {
            throw new IllegalStateException(message + " The selected locale is unavailable.");
        }
        System.out.println("SKIP: " + message);
        return false;
    }
}
