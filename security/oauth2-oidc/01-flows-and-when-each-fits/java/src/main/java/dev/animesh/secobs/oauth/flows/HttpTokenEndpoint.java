// Lesson 01 (Java): the token endpoint over HTTP (form POST, JSON answer, 4xx bodies kept, not thrown).
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.flows;

import java.util.Map;

import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.MediaType;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.web.client.RestClient;

public final class HttpTokenEndpoint implements DevicePoller.TokenEndpoint {
    private static final ParameterizedTypeReference<Map<String, Object>> JSON = new ParameterizedTypeReference<>() {
    };
    private final RestClient http;
    private final String tokenUrl;

    public HttpTokenEndpoint(RestClient http, String tokenUrl) {
        this.http = http;
        this.tokenUrl = tokenUrl;
    }

    @Override
    public DevicePoller.Response post(Map<String, String> form) {
        LinkedMultiValueMap<String, String> body = new LinkedMultiValueMap<>();
        form.forEach(body::add);
        return http.post().uri(tokenUrl).contentType(MediaType.APPLICATION_FORM_URLENCODED).body(body)
                .exchange((req, res) -> new DevicePoller.Response(res.getStatusCode().value(), res.bodyTo(JSON)));
    }
}
