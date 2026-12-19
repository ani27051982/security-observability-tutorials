/*
 * Vulnerable CORS: any origin, with credentials. Spring then echoes the caller's Origin back.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.owasp.a02.vuln;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
public class WebConfig implements WebMvcConfigurer {
    @Override
    public void addCorsMappings(CorsRegistry registry) {
        registry.addMapping("/**").allowedOriginPatterns("*").allowCredentials(true).allowedMethods("*"); // BUG
    }
}
