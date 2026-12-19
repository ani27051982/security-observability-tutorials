// Which origins can read the account with the victim's cookie, and which headers each path sends.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.api.headers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class HeadersCorsTest {
    static final Cookie SESSION = new Cookie("session", "lab-session-alice");
    @Autowired
    MockMvc mvc;

    MockHttpServletResponse call(String path, String origin) throws Exception {
        return mvc.perform(get(path).cookie(SESSION).header("Origin", origin)).andReturn().getResponse();
    }

    static boolean browserLetsPageRead(MockHttpServletResponse r, String origin) {
        return origin.equals(r.getHeader("Access-Control-Allow-Origin")) && "true".equals(r.getHeader("Access-Control-Allow-Credentials"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://evil-example.com", "null", "https://notexample.com"})
    void attackerOriginsReadTheAccountOnVulnerableOnly(String origin) throws Exception {
        MockHttpServletResponse v = call("/vulnerable/account", origin);
        assertThat(v.getContentAsString()).contains("4242");
        assertThat(browserLetsPageRead(v, origin)).isTrue();
        MockHttpServletResponse f = call("/fixed/account", origin);
        assertThat(f.getStatus()).isEqualTo(403);  // Spring rejects a CORS request from an unknown origin outright
        assertThat(browserLetsPageRead(f, origin)).isFalse();
    }

    @Test
    void theRealFrontendWorksWithVaryAndSecurityHeaders() throws Exception {
        MockHttpServletResponse f = call("/fixed/account", SecurityConfig.FRONTEND);
        assertThat(browserLetsPageRead(f, SecurityConfig.FRONTEND)).isTrue();
        assertThat(f.getHeaders("Vary")).contains("Origin");
        assertThat(f.getHeader("Access-Control-Expose-Headers")).isEqualTo("RateLimit");
        assertThat(f.getHeader("Strict-Transport-Security")).isEqualTo("max-age=63072000 ; includeSubDomains");
        assertThat(f.getHeader("Content-Security-Policy")).isEqualTo("default-src 'none'; frame-ancestors 'none'; base-uri 'none'");
        assertThat(f.getHeader("X-Content-Type-Options")).isEqualTo("nosniff");
        assertThat(f.getHeader("X-Frame-Options")).isEqualTo("DENY");
        assertThat(f.getHeader("Referrer-Policy")).isEqualTo("no-referrer");
        assertThat(f.getHeader("Cache-Control")).contains("no-store");
        assertThat(f.getHeader("Cross-Origin-Resource-Policy")).isEqualTo("same-origin");
        MockHttpServletResponse v = call("/vulnerable/account", SecurityConfig.FRONTEND);
        assertThat(v.getHeader("Vary")).isNull();
        assertThat(v.getHeader("Content-Security-Policy")).isNull();
        assertThat(v.getHeader("Strict-Transport-Security")).isNull();
    }

    @Test
    void preflightIsLimitedToWhatTheApiUses() throws Exception {
        mvc.perform(options("/fixed/account").header("Origin", SecurityConfig.FRONTEND).header("Access-Control-Request-Method", "PATCH")
                .header("Access-Control-Request-Headers", "content-type")).andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", SecurityConfig.FRONTEND))
                .andExpect(header().string("Access-Control-Max-Age", "600"));
        mvc.perform(options("/fixed/account").header("Origin", SecurityConfig.FRONTEND).header("Access-Control-Request-Method", "DELETE"))
                .andExpect(status().isForbidden()).andExpect(header().doesNotExist("Access-Control-Allow-Origin"));
        mvc.perform(options("/vulnerable/account").header("Origin", "null").header("Access-Control-Request-Method", "DELETE")
                .header("Access-Control-Request-Headers", "X-Debug")).andExpect(status().isNoContent())
                .andExpect(header().string("Access-Control-Allow-Methods", "DELETE"))
                .andExpect(header().string("Access-Control-Allow-Headers", "X-Debug"));
        mvc.perform(options("/vulnerable/account").header("Origin", "null").header("Access-Control-Request-Method", "GET"))
                .andExpect(header().string("Access-Control-Allow-Headers", "*"));
    }

    @Test
    void sessionsHealthAndTheSuffixBug() throws Exception {
        mvc.perform(get("/healthz")).andExpect(jsonPath("$.status").value("ok"));
        mvc.perform(get("/fixed/account")).andExpect(status().isUnauthorized());
        mvc.perform(get("/vulnerable/account").header("Origin", "https://evil.test")).andExpect(status().isUnauthorized())
                .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));
        assertThat(VulnerableCorsFilter.suffixTrusted("https://evil-example.com")).isTrue();
        assertThat(VulnerableCorsFilter.suffixTrusted("https://example.com.evil.test")).isFalse();
    }
}
