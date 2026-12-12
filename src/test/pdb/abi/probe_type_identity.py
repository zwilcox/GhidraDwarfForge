"""Build controlled TPI variants on the hosted aggregate experiment branch."""
import argparse
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("variant", choices=("unique-type-name", "complete-signature-type"))
    args = parser.parse_args()
    path = Path("src/main/java/ghidradwarfforge/pdb/TypeTable.java")
    source = path.read_text(encoding="utf-8")
    if args.variant == "unique-type-name":
        before = "return sharedNames.contains(name) ? key : null;"
        after = 'return "GhidraDwarfForge:" + key;'
    else:
        before = "procedure.parameters().forEach(parameter -> arguments.add(reference(parameter)));"
        after = """for (String parameter : procedure.parameters()) {
            String key = withoutTypedefs(parameter);
            PdbTypes.Type type = types.get(key);
            if (type instanceof PdbTypes.Aggregate && complete.containsKey(key)) {
                arguments.add(complete.get(key));
            }
            else {
                arguments.add(reference(parameter));
            }
        }"""
    if source.count(before) != 1:
        raise ValueError(f"The writer source no longer matches this experiment: {before}")
    path.write_text(source.replace(before, after), encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
