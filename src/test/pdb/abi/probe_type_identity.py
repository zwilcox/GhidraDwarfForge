"""Build controlled module variants on the hosted aggregate experiment branch."""
import argparse
from pathlib import Path


def patch(source, before, after):
    if source.count(before) != 1:
        raise ValueError(f"The writer source no longer matches this experiment: {before}")
    return source.replace(before, after)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("variant", choices=("whole-text-contribution", "build-info-after-symbols"))
    args = parser.parse_args()
    path = Path("src/main/java/ghidradwarfforge/pdb/PdbWriter.java")
    source = path.read_text(encoding="utf-8")
    if args.variant == "whole-text-contribution":
        before = """        var streams = new DbiStream.Streams(GLOBALS_STREAM, PUBLICS_STREAM, SYMBOLS_STREAM, SECTION_HEADERS_STREAM);"""
        after = """        if (modules.size() == 1 && !contributions.isEmpty()
                && contributions.stream().allMatch(contribution -> contribution.section() == 1)) {
            var text = content.sections().getFirst();
            var joined = new DbiStream.Contribution(1, 0, text.extent(), text.characteristics(), 0);
            contributions.clear();
            contributions.add(joined);
            var module = modules.getFirst();
            modules.set(0, new DbiStream.Module(module.name(), module.objectName(), module.stream(),
                module.symbolBytes(), module.lineBytes(), module.files(), joined));
        }
        var streams = new DbiStream.Streams(GLOBALS_STREAM, PUBLICS_STREAM, SYMBOLS_STREAM, SECTION_HEADERS_STREAM);"""
        source = patch(source, before, after)
    else:
        record = "            stream.bytes(SymbolRecords.buildInfo(types.buildInfo(SymbolRecords.PRODUCER, module.objectName())));\n"
        source = patch(source, record, "")
        source = patch(source, "            int symbolBytes = stream.size();", record + "            int symbolBytes = stream.size();")
    path.write_text(source, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
