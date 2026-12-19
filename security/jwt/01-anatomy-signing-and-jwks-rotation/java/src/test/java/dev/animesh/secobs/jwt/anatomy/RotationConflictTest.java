// Defaults: rotation too early is a 409, admin routes are hidden when lab.admin is off. Author: Animesh Kumar Dubey
package dev.animesh.secobs.jwt.anatomy;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;

class RotationConflictTest {
    @SpringBootTest(properties = {"lab.admin=true"})
    @AutoConfigureMockMvc
    @org.junit.jupiter.api.Nested
    class Admin {
        @Autowired
        MockMvc mvc;

        @Test
        void tooEarly() throws Exception {
            mvc.perform(post("/admin/rotate")).andExpect(status().isConflict());
        }
    }

    @SpringBootTest
    @AutoConfigureMockMvc
    @org.junit.jupiter.api.Nested
    class NoAdmin {
        @Autowired
        MockMvc mvc;

        @Test
        void hidden() throws Exception {
            mvc.perform(post("/admin/rotate")).andExpect(status().isNotFound());
            mvc.perform(post("/admin/purge")).andExpect(status().isNotFound());
        }
    }
}
