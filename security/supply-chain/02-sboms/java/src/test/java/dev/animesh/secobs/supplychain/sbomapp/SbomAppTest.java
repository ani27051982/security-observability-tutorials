/*
 * The orders API answers and serves the SBOM Maven embedded in it; the Python tests compare it with Syft.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.supplychain.sbomapp;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class SbomAppTest {

    @Autowired
    MockMvc mvc;

    @Test
    void ordersAnswer() throws Exception {
        mvc.perform(get("/orders/7")).andExpect(jsonPath("$.status").value("shipped"));
    }

    @Test
    void actuatorServesTheSbomBuiltByMaven() throws Exception {
        mvc.perform(get("/actuator/sbom/application")).andExpect(jsonPath("$.bomFormat").value("CycloneDX"))
                .andExpect(jsonPath("$.metadata.component.name").value("supplychain-sbom-app"))
                .andExpect(jsonPath("$.components[?(@.name == 'spring-webmvc')]").exists());
    }

    @Test
    void mainStarts() {
        SbomAppApplication.main(new String[] {"--server.port=0"});
    }
}
