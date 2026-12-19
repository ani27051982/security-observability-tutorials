// Lesson 01 (Java): GET /flows (the grants and their OAuth 2.1 status) and POST /advise (one client profile).
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.flows;

import java.util.List;
import java.util.Map;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class FlowController {
    static final List<Map<String, String>> FLOWS = List.of(
            Map.of("flow", FlowAdvisor.AUTH_CODE_PKCE, "grant_type", "authorization_code", "oauth_2_1", "required, PKCE mandatory"),
            Map.of("flow", FlowAdvisor.CLIENT_CREDENTIALS, "grant_type", "client_credentials", "oauth_2_1", "kept"),
            Map.of("flow", FlowAdvisor.DEVICE_CODE, "grant_type", DevicePoller.DEVICE_GRANT, "oauth_2_1", "separate RFC 8628"),
            Map.of("flow", "refresh_token", "grant_type", "refresh_token", "oauth_2_1", "kept; public clients must rotate or bind"),
            Map.of("flow", "implicit", "grant_type", "(response_type=token)", "oauth_2_1", "removed"),
            Map.of("flow", "password", "grant_type", "password", "oauth_2_1", "removed"));

    @GetMapping("/flows")
    public List<Map<String, String>> flows() {
        return FLOWS;
    }

    @PostMapping("/advise")
    public FlowAdvisor.Advice advise(@RequestBody FlowAdvisor.ClientProfile profile) {
        return FlowAdvisor.advise(profile);
    }
}
