package docking.widgets.filechooser;

import java.io.File;
import java.io.FileFilter;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

/** Use the SDK's model-injection constructor to hold an actual directory scan in the GUI fixture. */
public final class DelayedDirectoryListing {
    private DelayedDirectoryListing() { }

    public static GhidraFileChooser create(Runnable beforeListing) {
        var owner = new AtomicReference<GhidraFileChooser>();
        var model = new LocalFileChooserModel(owner::get) {
            @Override
            public List<File> getListing(File directory, FileFilter filter) {
                beforeListing.run();
                return super.getListing(directory, filter);
            }
        };
        var chooser = new GhidraFileChooser(model, null);
        owner.set(chooser);
        return chooser;
    }
}
