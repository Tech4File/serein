package io.serein.chat;

import android.content.Context;
import android.content.res.Configuration;
import android.content.res.Resources;
import android.test.AndroidTestCase;
import java.util.Locale;

/** Exercises formatted, translatable labels with the app's real Android resources. */
public final class SereinUiResourcesTest extends AndroidTestCase {
    private Resources englishResources() {
        Configuration configuration = new Configuration(getContext().getResources().getConfiguration());
        configuration.setLocale(Locale.ENGLISH);
        Context english = getContext().createConfigurationContext(configuration);
        return english.getResources();
    }

    public void testConnectionAndRequestMessagesRetainValues() {
        Resources resources = englishResources();
        assertEquals("Reachable\nAPI: ok · Database: ok · Web: ok · Email: disabled",
                resources.getString(R.string.connection_check_result, "Reachable", "ok", "ok", "ok", "disabled"));
        assertEquals("Request sent to @alex. It will appear in Requests until accepted.",
                resources.getString(R.string.contact_request_sent, "alex"));
    }

    public void testAttachmentCountsUseSingularAndPlural() {
        Resources resources = englishResources();
        assertEquals("1 document · newest first", resources.getQuantityString(R.plurals.document_count, 1, 1));
        assertEquals("2 documents · newest first", resources.getQuantityString(R.plurals.document_count, 2, 2));
        assertEquals("1 media file · newest first", resources.getQuantityString(R.plurals.media_file_count, 1, 1));
        assertEquals("3 media files · newest first", resources.getQuantityString(R.plurals.media_file_count, 3, 3));
    }

    public void testGifResultLabelDisclosesMetadata() {
        Resources resources = englishResources();
        String query = resources.getString(R.string.gif_search_label, "cats");
        assertEquals("Search: cats · 3 GIFs · search terms and request metadata go to nekos.best.",
                resources.getString(R.string.gif_results_privacy, query, 3));
    }
}
