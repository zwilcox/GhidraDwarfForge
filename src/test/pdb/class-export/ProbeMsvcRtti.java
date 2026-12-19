// Read the layouts identified by the host's Microsoft RTTI analysis and the matching original executable.
//@category Tests
import ghidra.app.script.GhidraScript;
import ghidradwarfforge.pe.PeImage;
import ghidradwarfforge.targets.GhidraMsvcRtti;
import ghidradwarfforge.targets.MsvcClassHierarchy;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public class ProbeMsvcRtti extends GhidraScript {
    @Override
    protected void run() throws Exception {
        var image = Path.of(getScriptArgs()[0]);
        var pe = PeImage.read(image, monitor::isCancelled);
        List<MsvcClassHierarchy> found;
        try (var original = FileChannel.open(image)) {
            found = GhidraMsvcRtti.read(currentProgram, pe, original, monitor, this::println);
        }
        var byName = new LinkedHashMap<String, MsvcClassHierarchy>();
        for (var hierarchy : found) {
            var descriptor = hierarchy.bases().getFirst().descriptor();
            if (byName.put(descriptor.typeName(), hierarchy) != null) throw new AssertionError("Ambiguous class name " + descriptor.typeName());
            println("Observed MSVC class " + descriptor.typeName() + " " + descriptor.uniqueName());
            for (var base : hierarchy.bases()) println("  " + base);
            for (var table : hierarchy.tables()) println("  " + table);
            for (var method : hierarchy.methods()) println("  " + method);
        }
        var drawing = byName.get("shapes::Drawing");
        if (drawing == null || !drawing.bases().getFirst().descriptor().uniqueName().equals(".?AUDrawing@shapes@@")) {
            throw new AssertionError("Could not identify the complete Drawing hierarchy from original RTTI");
        }
        var direct = new LinkedHashSet<String>();
        var sharedParents = new LinkedHashSet<String>();
        for (var base : drawing.bases()) {
            if (base.parent() == 0) direct.add(base.descriptor().typeName());
            if (!base.descriptor().typeName().equals("shapes::Shared")) continue;
            if (!base.descriptor().virtual() || base.descriptor().vbtableDisplacement() < 4 ||
                    (base.descriptor().vbtableDisplacement() & 3) != 0) throw new AssertionError("No Shared vbtable slot");
            sharedParents.add(drawing.bases().get(base.parent()).descriptor().typeName());
        }
        if (!direct.equals(Set.of("shapes::Single", "shapes::Label", "shapes::LeftArm", "shapes::RightArm")) ||
                !sharedParents.equals(Set.of("shapes::LeftArm", "shapes::RightArm"))) {
            throw new AssertionError("Unexpected direct or virtual bases for Drawing: " + direct + " / " + sharedParents);
        }
        int labelOffset = drawing.bases().stream().filter(base -> base.parent() == 0 &&
            base.descriptor().typeName().equals("shapes::Label")).findFirst().orElseThrow().descriptor().memberDisplacement();
        var offsets = drawing.tables().stream().map(MsvcClassHierarchy.VfTable::objectOffset).toList();
        if (labelOffset <= 0 || !offsets.containsAll(List.of(0, labelOffset))) {
            throw new AssertionError("Missing primary or Label virtual table in Drawing: " + offsets);
        }
        long overloads = drawing.methods().stream().filter(method -> method.name().equals("adjust") &&
            method.isConst() && !method.isVirtual() && method.access() == MsvcClassHierarchy.Access.PUBLIC)
            .map(MsvcClassHierarchy.Method::decoratedName).distinct().count();
        boolean primary = drawing.methods().stream().anyMatch(method -> method.name().equals("measure") &&
            method.isConst() && method.isVirtual() && drawing.tables().stream().anyMatch(table ->
                table.objectOffset() == 0 && table.functionAddresses().contains(method.address())));
        if (overloads != 2 || !primary) throw new AssertionError("Original method overloads or primary virtual call are missing");
        // Root, a base inside Crown's virtual base Trunk, carries Trunk's vbptr and vbtable displacements.
        var crown = byName.get("shapes::Crown");
        if (crown == null) throw new AssertionError("Could not identify the Crown hierarchy from original RTTI");
        var shape = new ArrayList<String>();
        for (var base : crown.bases()) {
            if (base.parent() < 0) continue;
            var descriptor = base.descriptor();
            var parent = crown.bases().get(base.parent()).descriptor();
            shape.add(descriptor.typeName() + (descriptor.virtual() ? (parent.virtual() &&
                parent.vbptrDisplacement() == descriptor.vbptrDisplacement() &&
                parent.vbtableDisplacement() == descriptor.vbtableDisplacement() ? " inside " + parent.typeName()
                : " virtual") : " direct"));
        }
        if (!shape.equals(List.of("shapes::Trunk virtual", "shapes::Root inside shapes::Trunk"))) {
            throw new AssertionError("Crown's RTTI does not place Root inside its virtual base Trunk: " + crown.bases());
        }
        println("ORIGINAL_MSVC_HIERARCHY " + currentProgram.getLanguageID() + " " + direct + " " + sharedParents + " " + shape);
    }
}
