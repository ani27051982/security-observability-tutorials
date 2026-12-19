// Lesson 08 (Java): the BFF's OAuth client (confidential, PKCE), its security rules (CSRF for SPAs, OIDC
// logout), and the RestClient that adds the user's token and speaks mTLS to the orders service.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.bff;

import java.net.http.HttpClient;
import java.util.Map;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ssl.NoSuchSslBundleException;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProviderBuilder;
import org.springframework.security.oauth2.client.oidc.web.logout.OidcClientInitiatedLogoutSuccessHandler;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.client.web.client.OAuth2ClientHttpRequestInterceptor;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.client.RestClient;

@Configuration
public class BffConfig {

    @Bean
    ClientRegistrationRepository registrations(@Value("${app.oidc.issuer}") String issuer,
                                               @Value("${app.oidc.client-id}") String clientId,
                                               @Value("${app.oidc.client-secret}") String secret) {
        String oidc = issuer + "/protocol/openid-connect";
        return new InMemoryClientRegistrationRepository(ClientRegistration.withRegistrationId("keycloak")
                .clientId(clientId).clientSecret(secret)
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
                .scope("openid", "orders.read")
                .issuerUri(issuer).authorizationUri(oidc + "/auth").tokenUri(oidc + "/token").jwkSetUri(oidc + "/certs")
                .userInfoUri(oidc + "/userinfo").userNameAttributeName("preferred_username")
                .providerConfigurationMetadata(Map.of("end_session_endpoint", oidc + "/logout"))
                .build());
    }

    @Bean
    SecurityFilterChain security(HttpSecurity http, ClientRegistrationRepository registrations) throws Exception {
        DefaultOAuth2AuthorizationRequestResolver resolver = new DefaultOAuth2AuthorizationRequestResolver(
                registrations, OAuth2AuthorizationRequestRedirectFilter.DEFAULT_AUTHORIZATION_REQUEST_BASE_URI);
        resolver.setAuthorizationRequestCustomizer(OAuth2AuthorizationRequestCustomizers.withPkce());
        OidcClientInitiatedLogoutSuccessHandler logout = new OidcClientInitiatedLogoutSuccessHandler(registrations);
        logout.setPostLogoutRedirectUri("{baseUrl}/");
        http.authorizeHttpRequests(a -> a.requestMatchers("/healthz").permitAll().anyRequest().authenticated())
                .oauth2Login(o -> o.authorizationEndpoint(e -> e.authorizationRequestResolver(resolver)))
                // the SPA reads XSRF-TOKEN (not HttpOnly) and sends it back as X-XSRF-TOKEN on every POST
                .csrf(c -> c.spa())
                .logout(l -> l.logoutSuccessHandler(logout));
        return http.build();
    }

    @Bean
    OAuth2AuthorizedClientManager clientManager(ClientRegistrationRepository registrations,
                                                OAuth2AuthorizedClientRepository authorizedClients) {
        DefaultOAuth2AuthorizedClientManager m = new DefaultOAuth2AuthorizedClientManager(registrations, authorizedClients);
        // refresh the access token (30 s before it expires, the default skew) with the stored refresh token
        m.setAuthorizedClientProvider(OAuth2AuthorizedClientProviderBuilder.builder().authorizationCode().refreshToken().build());
        return m;
    }

    /** JDK HttpClient with the "bff" SSL bundle (client certificate and CA) when one is configured. */
    static HttpClient httpClient(SslBundles bundles) {
        HttpClient.Builder b = HttpClient.newBuilder();
        if (bundles != null) {
            try {
                b.sslContext(bundles.getBundle("bff").createSslContext());
            } catch (NoSuchSslBundleException e) {
                // no mTLS configured: plain TLS with the JVM's trust store
            }
        }
        return b.build();
    }

    @Bean
    RestClient orders(@Value("${app.orders-url}") String ordersUrl, OAuth2AuthorizedClientManager manager,
                      ObjectProvider<SslBundles> bundles) {
        OAuth2ClientHttpRequestInterceptor oauth = new OAuth2ClientHttpRequestInterceptor(manager);
        oauth.setClientRegistrationIdResolver(request -> "keycloak");
        return RestClient.builder().baseUrl(ordersUrl)
                .requestFactory(new JdkClientHttpRequestFactory(httpClient(bundles.getIfAvailable())))
                .requestInterceptor(oauth).build();
    }
}
