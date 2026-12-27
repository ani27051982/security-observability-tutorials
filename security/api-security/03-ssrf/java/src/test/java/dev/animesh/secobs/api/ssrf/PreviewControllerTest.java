// The preview endpoints with MockMvc against the lab servers. Author: Animesh Kumar Dubey
package dev.animesh.secobs.api.ssrf;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.hamcrest.Matchers;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class PreviewControllerTest {
    static final LabServers LAB;

    static {
        try {
            LAB = new LabServers();
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Autowired
    MockMvc mvc;

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("lab.allowed-hosts", () -> "cdn.lab.test");
        r.add("lab.allowed-ports", () -> "80,443," + LAB.cdnPort());
        r.add("lab.hosts", () -> "cdn.lab.test=127.0.0.2");
        r.add("lab.public-nets", () -> "127.0.0.2/32");
    }

    @AfterAll
    static void stop() {
        LAB.close();
    }

    String json(String url) {
        return "{\"url\":\"" + url + "\"}";
    }

    @Test
    void threeFetchers() throws Exception {
        mvc.perform(get("/healthz")).andExpect(jsonPath("$.status").value("ok"));
        mvc.perform(post("/vulnerable/preview").contentType(MediaType.APPLICATION_JSON).content(json(LAB.metaUrl())))
                .andExpect(jsonPath("$.body").value(Matchers.containsString("LAB-FAKE")));
        mvc.perform(post("/naive/preview").contentType(MediaType.APPLICATION_JSON).content(json(LAB.metaUrl())))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/fixed/preview").contentType(MediaType.APPLICATION_JSON).content(json(LAB.metaUrl())))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.detail").value("this URL cannot be previewed"));
        mvc.perform(post("/fixed/preview").contentType(MediaType.APPLICATION_JSON)
                .content(json("http://cdn.lab.test:" + LAB.cdnPort() + "/big"))).andExpect(status().isBadGateway())
                .andExpect(jsonPath("$.detail").value("upstream error"));
        mvc.perform(post("/fixed/preview").contentType(MediaType.APPLICATION_JSON)
                .content(json("http://cdn.lab.test:" + LAB.cdnPort() + "/logo.txt"))).andExpect(jsonPath("$.body").value("public logo bytes"));
        mvc.perform(post("/vulnerable/preview").contentType(MediaType.APPLICATION_JSON).content(json("http://127.0.0.1:1/")))
                .andExpect(status().isBadGateway());
    }
}
