/*
 * The HTTP flow: write, rotate, re-wrap, retire, read; and a record left on a retired key answers 410.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.envelope;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
class RecordControllerTest {

    @Autowired
    MockMvc mvc;

    @Test
    void rotateRewrapRetireThenRead() throws Exception {
        mvc.perform(put("/records/o1").contentType("text/plain").content("ship to Berlin")).andExpect(status().isOk());
        mvc.perform(post("/admin/rotate")).andExpect(jsonPath("$.recordsByKek.length()").value(1));
        mvc.perform(post("/admin/rewrap")).andExpect(jsonPath("$.rewrapped").value(1))
                .andExpect(jsonPath("$.dataBytesUntouched").value(14 + 28 + 5));
        mvc.perform(post("/admin/retire")).andExpect(jsonPath("$.keys.length()").value(1));
        mvc.perform(get("/records/o1")).andExpect(jsonPath("$.text").value("ship to Berlin"));
        mvc.perform(get("/records/none")).andExpect(status().isNotFound());
    }

    @Test
    void aWriteDuringTheRewrapIsNotLost() throws Exception {
        EnvelopeCipherTest.InterruptedRing kek = new EnvelopeCipherTest.InterruptedRing();
        RecordController c = new RecordController(kek);
        c.put("o1", "old address");
        kek.rotate();
        kek.action = () -> c.put("o1", "new address"); // a request between the job's read and its write
        c.rewrap();
        assertThat(c.get("o1").get("text")).isEqualTo("new address");
    }

    @Test
    void retiringBeforeRewrappingShredsTheRecord() throws Exception {
        mvc.perform(put("/records/o1").contentType("text/plain").content("x")).andExpect(status().isOk());
        mvc.perform(post("/admin/rotate"));
        mvc.perform(post("/admin/retire"));
        mvc.perform(get("/records/o1")).andExpect(status().isGone());
    }
}
