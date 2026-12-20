package org.owasp.webgoat.lessons.deserialization;

import static org.hamcrest.Matchers.is;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.setup.MockMvcBuilders.standaloneSetup;

import org.dummy.insecure.framework.VulnerableTaskHolder;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.junit.jupiter.MockitoExtension;
import org.owasp.webgoat.container.assignments.AssignmentEndpointTest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;

/**
 * RGR regression tests for the insecure-deserialization remediation (CWE-502) in {@link
 * InsecureDeserializationTask}.
 *
 * <p>Before the fix a Base64 token was fed straight into {@code ObjectInputStream.readObject()}; the
 * gadget {@code VulnerableTaskHolder} ran an OS command during deserialization. After the fix a
 * JEP-290 ObjectInputFilter rejects any non-JDK class, so the gadget is refused before
 * instantiation and the lesson can no longer be "solved" by it. The benign JDK path is unaffected.
 */
@ExtendWith(MockitoExtension.class)
class RgrDeserializationFixTest extends AssignmentEndpointTest {

  private MockMvc mockMvc;

  @BeforeEach
  void setup() {
    InsecureDeserializationTask task = new InsecureDeserializationTask();
    init(task);
    this.mockMvc = standaloneSetup(task).build();
  }

  @Test
  @DisplayName("Command gadget is rejected by the allowlist filter (no RCE, not solved)")
  void gadgetIsRejected() throws Exception {
    String token = SerializationHelper.toString(new VulnerableTaskHolder("wait", "sleep 5"));
    mockMvc
        .perform(MockMvcRequestBuilders.post("/InsecureDeserialization/task").param("token", token))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.lessonCompleted", is(false)));
  }

  @Test
  @DisplayName("Benign JDK String still deserializes (filter does not over-block)")
  void benignStringStillDeserializes() throws Exception {
    // A plain serialized String is a java.* type and must stay allowed.
    String token = SerializationHelper.toString("just a string");
    mockMvc
        .perform(MockMvcRequestBuilders.post("/InsecureDeserialization/task").param("token", token))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.lessonCompleted", is(false)));
  }
}
