// Alice reads and changes Bob's invoices on /vulnerable and cannot on /fixed. Author: Animesh Kumar Dubey
package dev.animesh.secobs.api.bola;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
class BolaTest {
    @Autowired
    MockMvc mvc;
    String alice;
    String bob;
    String carol;

    String login(String user) throws Exception {
        return "Bearer " + JsonPath.read(mvc.perform(post("/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"user\":\"" + user + "\"}")).andReturn().getResponse().getContentAsString(), "$.token");
    }

    @BeforeEach
    void tokens() throws Exception {
        alice = login("alice");
        bob = login("bob");
        carol = login("carol");
    }

    @Test
    void authenticationIsRequired() throws Exception {
        mvc.perform(get("/healthz")).andExpect(jsonPath("$.status").value("ok"));
        mvc.perform(get("/fixed/invoices/1002")).andExpect(status().isUnauthorized());
        mvc.perform(post("/login").contentType(MediaType.APPLICATION_JSON).content("{\"user\":\"mallory\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void readingSomeoneElsesInvoice() throws Exception {
        mvc.perform(get("/vulnerable/invoices/1002").header("Authorization", alice)).andExpect(jsonPath("$.owner_id").value(2));
        String other = mvc.perform(get("/fixed/invoices/1002").header("Authorization", alice)).andExpect(status().isNotFound())
                .andReturn().getResponse().getContentAsString();
        String missing = mvc.perform(get("/fixed/invoices/999999").header("Authorization", alice)).andExpect(status().isNotFound())
                .andReturn().getResponse().getContentAsString();
        assertThat(other).isEqualTo(missing);
        mvc.perform(get("/vulnerable/invoices/999999").header("Authorization", alice)).andExpect(status().isNotFound());
    }

    @Test
    void ownerFromTheQueryAndLeakedReferences() throws Exception {
        mvc.perform(get("/vulnerable/invoices").param("owner_id", "2").header("Authorization", alice))
                .andExpect(jsonPath("$.length()").value(15)).andExpect(jsonPath("$[0].owner_id").value(2));
        mvc.perform(get("/fixed/invoices").param("owner_id", "2").header("Authorization", alice))
                .andExpect(jsonPath("$[0].owner_id").value(1));
        String ref = JsonPath.read(mvc.perform(get("/fixed/invoices").header("Authorization", bob)).andReturn().getResponse()
                .getContentAsString(), "$[0].public_id");
        mvc.perform(get("/vulnerable/invoices/by-ref/" + ref).header("Authorization", alice)).andExpect(jsonPath("$.owner_id").value(2));
        mvc.perform(get("/vulnerable/invoices/by-ref/nope").header("Authorization", alice)).andExpect(status().isNotFound());
    }

    @Test
    void writingSomeoneElsesInvoiceAndTheSupportRole() throws Exception {
        String voidJson = "{\"status\":\"void\"}";
        mvc.perform(patch("/fixed/invoices/1002").header("Authorization", alice).contentType(MediaType.APPLICATION_JSON).content(voidJson))
                .andExpect(status().isNotFound());
        mvc.perform(patch("/vulnerable/invoices/1002").header("Authorization", alice).contentType(MediaType.APPLICATION_JSON)
                .content(voidJson)).andExpect(status().isOk());
        mvc.perform(get("/fixed/invoices/1002").header("Authorization", bob)).andExpect(jsonPath("$.status").value("void"));
        mvc.perform(patch("/fixed/invoices/1002").header("Authorization", bob).contentType(MediaType.APPLICATION_JSON)
                .content("{\"status\":\"paid\"}")).andExpect(jsonPath("$.status").value("paid"));
        mvc.perform(get("/fixed/invoices/1002").header("Authorization", carol)).andExpect(status().isOk());
        mvc.perform(patch("/fixed/invoices/1002").header("Authorization", carol).contentType(MediaType.APPLICATION_JSON)
                .content(voidJson)).andExpect(status().isNotFound());
    }

    @Test
    void aBodyWithoutAValueIsRejectedAndChangesNothing() throws Exception {
        for (String path : new String[] {"/vulnerable/invoices/1001", "/fixed/invoices/1001"}) {
            for (String body : new String[] {"{}", "{\"status\":null}"}) {
                mvc.perform(patch(path).header("Authorization", alice).contentType(MediaType.APPLICATION_JSON).content(body))
                        .andExpect(status().isUnprocessableContent());
            }
        }
        mvc.perform(get("/fixed/invoices").header("Authorization", alice)).andExpect(jsonPath("$[0].status").value("open"));
        mvc.perform(post("/login").contentType(MediaType.APPLICATION_JSON).content("{}")).andExpect(status().isUnprocessableContent());
    }

    @Test
    void enumerationWithOneAccount() throws Exception {
        int vulnerableForeign = 0;
        int fixedForeign = 0;
        for (long id = 1000; id < 1040; id++) {
            int v = mvc.perform(get("/vulnerable/invoices/" + id).header("Authorization", alice)).andReturn().getResponse().getStatus();
            String body = mvc.perform(get("/vulnerable/invoices/" + id).header("Authorization", alice)).andReturn().getResponse()
                    .getContentAsString();
            if (v == 200 && body.contains("\"owner_id\":2")) {
                vulnerableForeign++;
            }
            String f = mvc.perform(get("/fixed/invoices/" + id).header("Authorization", alice)).andReturn().getResponse().getContentAsString();
            if (f.contains("\"owner_id\":2")) {
                fixedForeign++;
            }
        }
        assertThat(vulnerableForeign).isEqualTo(15);
        assertThat(fixedForeign).isZero();
    }
}
