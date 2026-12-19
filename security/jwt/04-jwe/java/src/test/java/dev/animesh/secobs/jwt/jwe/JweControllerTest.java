// HTTP with MockMvc: the published key encrypts a forged token that only the naive endpoint believes.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.jwe;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class JweControllerTest {
    @Autowired
    MockMvc mvc;

    @Test
    void issueConsumeAndForge() throws Exception {
        mvc.perform(get("/healthz")).andExpect(jsonPath("$.status").value("ok"));
        String jwks = mvc.perform(get("/.well-known/jwks.json")).andExpect(jsonPath("$.keys[0].use").value("enc"))
                .andExpect(jsonPath("$.keys[0].d").doesNotExist()).andReturn().getResponse().getContentAsString();
        RSAKey pub = (RSAKey) JWKSet.parse(jwks).getKeys().get(0);
        String token = JsonPath.read(mvc.perform(post("/token").contentType(MediaType.APPLICATION_JSON).content("{\"sub\":\"alice\"}"))
                .andReturn().getResponse().getContentAsString(), "$.access_token");
        mvc.perform(get("/strict/me").header("Authorization", "Bearer " + token)).andExpect(jsonPath("$.email").value("alice@example.test"));
        String forged = Nested.encrypt(new Payload(Map.of("sub", "attacker", "role", "admin")), pub, JWEAlgorithm.RSA_OAEP_256,
                EncryptionMethod.A256GCM, false);
        mvc.perform(get("/naive/me").header("Authorization", "Bearer " + forged)).andExpect(jsonPath("$.role").value("admin"));
        mvc.perform(get("/strict/me").header("Authorization", "Bearer " + forged)).andExpect(status().isUnauthorized());
        mvc.perform(get("/naive/me").header("Authorization", "Bearer x")).andExpect(status().isUnauthorized());
    }
}
