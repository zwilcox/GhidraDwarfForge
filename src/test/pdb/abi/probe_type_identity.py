"""Build controlled procedure-record variants on the hosted aggregate experiment branch."""
import argparse
from pathlib import Path


def patch(path, before, after):
    source = path.read_text(encoding="utf-8")
    if source.count(before) != 1:
        raise ValueError(f"The writer source no longer matches this experiment: {before}")
    path.write_text(source.replace(before, after), encoding="utf-8", newline="\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("variant", choices=("signature-before-definition", "global-procedures"))
    args = parser.parse_args()
    root = Path("src/main/java/ghidradwarfforge")
    if args.variant == "signature-before-definition":
        before = """        for (PdbTypes.Type type : model.types()) {
            if (embedded.contains(type.key())) {"""
        after = """        for (PdbTypes.Type type : model.types()) {
            if (type instanceof PdbTypes.Procedure) {
                complete(type.key());
            }
        }
        for (PdbTypes.Type type : model.types()) {
            if (embedded.contains(type.key())) {"""
        patch(root / "pdb/TypeTable.java", before, after)
    else:
        before = """                var procedure = new PdbContent.Procedure(name, publicCode.contains(symbol.address()),
                    symbol.address(), size, type, scope);"""
        after = """                boolean trialGlobal = signature != null && name.startsWith("curated_");
                if (trialGlobal && publics.stream().noneMatch(alias -> alias.function()
                        && alias.address() == symbol.address() && alias.name().equals(name))) {
                    publics.add(new PdbContent.Public(name, symbol.address(), true));
                }
                var procedure = new PdbContent.Procedure(name, trialGlobal || publicCode.contains(symbol.address()),
                    symbol.address(), size, type, scope);"""
        patch(root / "pe/PdbSymbolPlan.java", before, after)


if __name__ == "__main__":
    main()
