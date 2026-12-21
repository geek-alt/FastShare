package com.fastshare.app;

import org.junit.Test;
import java.io.ByteArrayOutputStream;
import java.util.HashSet;
import static org.junit.Assert.*;

public class BundleSourceTest {
    @Test public void notesPreserveText() throws Exception {
        String text = "hello\n日本語";
        LocalStager.BundleSource note = new LocalStager.BundleSource(null, null, text);
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        note.write(null, bytes, () -> false);
        assertEquals(text, bytes.toString("UTF-8"));
        assertEquals("Note.txt", note.name());
    }

    @Test public void portableArchiveNames() {
        HashSet<String> seen = new HashSet<>();
        assertEquals("photo.jpg", LocalStager.BundleSource.unique(seen, "photo.jpg"));
        assertEquals("2-PHOTO.JPG", LocalStager.BundleSource.unique(seen, "PHOTO.JPG"));
        assertFalse(LocalStager.BundleSource.unique(seen, "../escape").contains("/"));
        assertFalse(LocalStager.BundleSource.unique(seen, "..").equals(".."));
    }
}
