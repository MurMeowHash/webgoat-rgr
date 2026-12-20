package org.owasp.webgoat.lessons.xxe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.owasp.webgoat.container.session.WebSession;

/**
 * RGR regression tests for the XXE remediation (CWE-611) in {@link CommentsCache#parseXml}.
 *
 * <p>Before the fix the StAX parser resolved external entities, so a comment carrying a DOCTYPE with
 * a SYSTEM entity disclosed local files (classic, blind and parameter-entity XXE). After the fix
 * DTD processing is disabled unconditionally, so any document with a DOCTYPE is rejected while a
 * normal comment still parses. These tests fail if the hardening is ever removed.
 */
class RgrXxeFixTest {

  private final CommentsCache cache = new CommentsCache(mock(WebSession.class));

  @Test
  @DisplayName("Benign XML comment is still parsed correctly")
  void benignCommentIsParsed() throws Exception {
    Comment c = cache.parseXml("<comment><text>hello world</text></comment>");
    assertEquals("hello world", c.getText());
  }

  @Test
  @DisplayName("Classic XXE payload (file disclosure) is rejected, not resolved")
  void classicXxeIsRejected() {
    String payload =
        "<?xml version=\"1.0\" standalone=\"yes\" ?>"
            + "<!DOCTYPE user [<!ENTITY root SYSTEM \"file:///etc/hostname\"> ]>"
            + "<comment><text>&root;</text></comment>";
    // DTD processing is disabled -> parsing fails before any entity is resolved.
    Exception e = assertThrows(Exception.class, () -> cache.parseXml(payload));
    assertTrue(dtdWasDisabled(e), "expected XXE to be neutralised, got: " + e);
  }

  @Test
  @DisplayName("Blind/OOB XXE with parameter entities is rejected")
  void blindParameterEntityXxeIsRejected() {
    String payload =
        "<?xml version=\"1.0\"?>"
            + "<!DOCTYPE comment ["
            + "<!ENTITY % file SYSTEM \"file:///etc/hostname\">"
            + "<!ENTITY % all \"<!ENTITY send SYSTEM 'http://127.0.0.1/?x=%file;'>\">"
            + "%all;]>"
            + "<comment><text>&send;</text></comment>";
    Exception e = assertThrows(Exception.class, () -> cache.parseXml(payload));
    assertTrue(dtdWasDisabled(e), "expected XXE to be neutralised, got: " + e);
  }

  private static boolean dtdWasDisabled(Throwable t) {
    for (Throwable c = t; c != null; c = c.getCause()) {
      String m = c.getMessage();
      if (m != null) {
        String u = m.toUpperCase();
        // With DTDs disabled the DOCTYPE is ignored, so the external entity is
        // never declared/resolved -> any of these proves the XXE was neutralised.
        if (u.contains("DOCTYPE") || u.contains("NOT DECLARED") || u.contains("SUPPORT_DTD")) {
          return true;
        }
      }
    }
    return false;
  }
}
