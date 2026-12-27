// Server-owned fields are writable on /vulnerable and rejected with 422 on /fixed. Author: Animesh Kumar Dubey
package dev.animesh.secobs.api.massassign;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class MassAssignmentTest {
    static final String ATTACK = "{\"email\":\"eve@example.test\",\"display_name\":\"Eve\",\"role\":\"admin\",\"is_verified\":true,"
            + "\"credit_cents\":1000000,\"org_id\":2}";
    @Autowired
    MockMvc mvc;

    String token() throws Exception {
        return "Bearer " + JsonPath.read(mvc.perform(post("/fixed/signup").contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"eve@example.test\",\"display_name\":\"Eve\"}")).andExpect(jsonPath("$.account.role").value("user"))
                .andReturn().getResponse().getContentAsString(), "$.token");
    }

    @Test
    void signupWithPrivilegedFields() throws Exception {
        mvc.perform(post("/vulnerable/signup").contentType(MediaType.APPLICATION_JSON).content(ATTACK))
                .andExpect(jsonPath("$.account.role").value("admin")).andExpect(jsonPath("$.account.is_verified").value(true))
                .andExpect(jsonPath("$.account.credit_cents").value(1000000)).andExpect(jsonPath("$.account.org_id").value(2));
        mvc.perform(post("/fixed/signup").contentType(MediaType.APPLICATION_JSON).content(ATTACK)).andExpect(status().isUnprocessableContent())
                .andExpect(jsonPath("$.rejected_fields.length()").value(4));
        mvc.perform(post("/fixed/signup").contentType(MediaType.APPLICATION_JSON).content("{\"email\":\"nope\",\"display_name\":\"\"}"))
                .andExpect(jsonPath("$.rejected_fields.length()").value(2));
    }

    @Test
    void vulnerableSignupChoosesItsOwnId() throws Exception {
        mvc.perform(post("/vulnerable/signup").contentType(MediaType.APPLICATION_JSON).content("{\"id\":424242,\"email\":\"x@y\"}"))
                .andExpect(jsonPath("$.account.id").value(424242));
    }

    @ParameterizedTest
    @CsvSource({"role,\"admin\"", "is_verified,true", "credit_cents,1000000", "org_id,2"})
    void profileUpdateWithEachServerOwnedField(String field, String value) throws Exception {
        String auth = token();
        String body = "{\"" + field + "\":" + value + "}";
        mvc.perform(patch("/fixed/users/me").header("Authorization", auth).contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isUnprocessableContent()).andExpect(jsonPath("$.rejected_fields[0]").value(field));
        mvc.perform(patch("/vulnerable/users/me").header("Authorization", auth).contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isOk());
        mvc.perform(get("/users/me").header("Authorization", auth)).andExpect(jsonPath("$." + field).value(
                value.equals("true") ? (Object) true : value.startsWith("\"") ? value.replace("\"", "") : (Object) Integer.parseInt(value)));
    }

    @Test
    void fixedUpdateRefusesNullBlankAndTooLongValues() throws Exception {
        String auth = token();
        for (String body : new String[] {"{\"email\":null}", "{\"display_name\":null}", "{\"display_name\":\"   \"}",
            "{\"display_name\":\"" + "x".repeat(81) + "\"}", "{\"email\":\"a@" + "b".repeat(253) + "\"}"}) {
            mvc.perform(patch("/fixed/users/me").header("Authorization", auth).contentType(MediaType.APPLICATION_JSON).content(body))
                    .andExpect(status().isUnprocessableContent()).andExpect(jsonPath("$.rejected_fields.length()").value(1));
        }
        mvc.perform(get("/users/me").header("Authorization", auth)).andExpect(jsonPath("$.email").value("eve@example.test"))
                .andExpect(jsonPath("$.display_name").value("Eve"));
    }

    @Test
    void fixedUpdateChangesOnlyWhatWasSentAndNeedsAuth() throws Exception {
        String auth = token();
        mvc.perform(patch("/fixed/users/me").header("Authorization", auth).contentType(MediaType.APPLICATION_JSON)
                .content("{\"display_name\":\"Eve A.\"}")).andExpect(jsonPath("$.display_name").value("Eve A."))
                .andExpect(jsonPath("$.email").value("eve@example.test"));
        mvc.perform(patch("/fixed/users/me").header("Authorization", auth).contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"new@example.test\"}")).andExpect(jsonPath("$.email").value("new@example.test"));
        mvc.perform(patch("/fixed/users/me").header("Authorization", auth).contentType(MediaType.APPLICATION_JSON)
                .content("{\"favourite_colour\":\"red\"}")).andExpect(jsonPath("$.rejected_fields[0]").value("favourite_colour"));
        for (String path : new String[] {"/fixed/users/me", "/vulnerable/users/me"}) {
            mvc.perform(patch(path).contentType(MediaType.APPLICATION_JSON).content("{}")).andExpect(status().isUnauthorized());
        }
        mvc.perform(get("/users/me")).andExpect(status().isUnauthorized());
        mvc.perform(get("/healthz")).andExpect(jsonPath("$.status").value("ok"));
    }
}
