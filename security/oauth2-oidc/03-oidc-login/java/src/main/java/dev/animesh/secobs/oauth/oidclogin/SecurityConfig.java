// Lesson 03 (Java): oauth2Login for a confidential client. Spring's OidcIdTokenValidator checks iss, aud,
// azp, exp and iat, its login provider the nonce (at_hash is not compared); the OIDC user service calls
// userinfo and refuses a different sub. Logout ends the local session, then redirects to the provider's
// end_session_endpoint with id_token_hint.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.oidclogin;

import java.util.Map;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.client.oidc.web.logout.OidcClientInitiatedLogoutSuccessHandler;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {

    @Bean
    ClientRegistrationRepository clientRegistrations(@Value("${app.oidc.issuer}") String issuer,
                                                     @Value("${app.oidc.client-id}") String clientId,
                                                     @Value("${app.oidc.client-secret}") String secret) {
        String oidc = issuer + "/protocol/openid-connect";
        ClientRegistration keycloak = ClientRegistration.withRegistrationId("keycloak")
                .clientId(clientId).clientSecret(secret)
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
                .scope("openid", "profile", "email")
                .issuerUri(issuer) // the ID token's iss must equal this, character for character
                .authorizationUri(oidc + "/auth").tokenUri(oidc + "/token").jwkSetUri(oidc + "/certs")
                .userInfoUri(oidc + "/userinfo").userNameAttributeName("preferred_username")
                .providerConfigurationMetadata(Map.of("end_session_endpoint", oidc + "/logout"))
                .build();
        return new InMemoryClientRegistrationRepository(keycloak);
    }

    @Bean
    SecurityFilterChain security(HttpSecurity http, ClientRegistrationRepository registrations,
                                 @Value("${app.oidc.post-logout-redirect-uri}") String afterLogout) throws Exception {
        OidcClientInitiatedLogoutSuccessHandler logout = new OidcClientInitiatedLogoutSuccessHandler(registrations);
        logout.setPostLogoutRedirectUri(afterLogout);
        http.authorizeHttpRequests(a -> a.requestMatchers("/healthz", "/logged-out").permitAll()
                        .anyRequest().authenticated())
                .oauth2Login(o -> { })
                .logout(l -> l.logoutSuccessHandler(logout));
        return http.build();
    }
}
