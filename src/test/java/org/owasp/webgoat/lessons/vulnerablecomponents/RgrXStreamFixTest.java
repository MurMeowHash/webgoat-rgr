package org.owasp.webgoat.lessons.vulnerablecomponents;

import static org.hamcrest.Matchers.is;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.setup.MockMvcBuilders.standaloneSetup;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.junit.jupiter.MockitoExtension;
import org.owasp.webgoat.container.assignments.AssignmentEndpointTest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;

/**
 * RGR regression tests for the vulnerable-component remediation (CWE-502 / CVE-2013-7285) in {@link
 * VulnerableComponentsLesson}.
 *
 * <p>XStream was bumped to 1.4.21 and locked down with the security framework (deny all, allow only
 * the Contact hierarchy). A dynamic-proxy / EventHandler / ProcessBuilder gadget can therefore no
 * longer be instantiated from untrusted XML, so the lesson is no longer solvable by it, while the
 * expected {@code <contact>} document still deserializes.
 */
@ExtendWith(MockitoExtension.class)
class RgrXStreamFixTest extends AssignmentEndpointTest {

  private static final String GADGET =
      "<contact class='dynamic-proxy'>"
          + "<interface>org.owasp.webgoat.lessons.vulnerablecomponents.Contact</interface>"
          + "<handler class='java.beans.EventHandler'>"
          + "<target class='java.lang.ProcessBuilder'>"
          + "<command><string>calc.exe</string></command>"
          + "</target><action>start</action>"
          + "</handler></contact>";

  private MockMvc mockMvc;

  @BeforeEach
  void setup() {
    VulnerableComponentsLesson lesson = new VulnerableComponentsLesson();
    init(lesson);
    this.mockMvc = standaloneSetup(lesson).build();
  }

  @Test
  @DisplayName("Dynamic-proxy RCE gadget is blocked by the XStream allowlist (not solved)")
  void gadgetIsBlocked() throws Exception {
    mockMvc
        .perform(
            MockMvcRequestBuilders.post("/VulnerableComponents/attack1").param("payload", GADGET))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.lessonCompleted", is(false)));
  }

  @Test
  @DisplayName("Expected <contact> document still deserializes after hardening")
  void benignContactStillParses() throws Exception {
    mockMvc
        .perform(
            MockMvcRequestBuilders.post("/VulnerableComponents/attack1")
                .param("payload", "<contact></contact>"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.lessonCompleted", is(false)));
  }
}
