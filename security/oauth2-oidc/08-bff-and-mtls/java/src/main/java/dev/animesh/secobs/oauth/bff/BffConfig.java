// Lesson 08 (Java): the BFF's OAuth client (confidential, PKCE), its security rules (CSRF for SPAs, OIDC
// logout), and the RestClient that adds the user's token and speaks mTLS to the orders service.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.bff;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ssl.NoSuchSslBundleException;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.http.converter.FormHttpMessageConverter;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.client.ClientAuthorizationException;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProviderBuilder;
import org.springframework.security.oauth2.client.endpoint.RestClientRefreshTokenTokenResponseClient;
import org.springframework.security.oauth2.client.http.OAuth2ErrorResponseErrorHandler;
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
import org.springframework.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter;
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
                                                OAuth2AuthorizedClientRepository authorizedClients,
                                                @Value("${app.oidc.timeout}") Duration timeout) {
        DefaultOAuth2AuthorizedClientManager m = new DefaultOAuth2AuthorizedClientManager(registrations, authorizedClients);
        // refresh the access token 30 s before it expires (Spring's default is 60 s) with the stored refresh token
        m.setAuthorizedClientProvider(OAuth2AuthorizedClientProviderBuilder.builder().authorizationCode()
                .refreshToken(r -> r.clockSkew(Duration.ofSeconds(30)).accessTokenResponseClient(refreshClient(timeout))).build());
        return oneAtATimePerUser(m);
    }

    /** Spring's refresh request with a timeout. Its own has none, and one that hangs would keep the user's lock for ever. */
    private static RestClientRefreshTokenTokenResponseClient refreshClient(Duration timeout) {
        JdkClientHttpRequestFactory http = new JdkClientHttpRequestFactory(HttpClient.newBuilder().connectTimeout(timeout).build());
        http.setReadTimeout(timeout);
        RestClientRefreshTokenTokenResponseClient client = new RestClientRefreshTokenTokenResponseClient();
        client.setRestClient(RestClient.builder().requestFactory(http)
                .messageConverters(List.of(new FormHttpMessageConverter(), new OAuth2AccessTokenResponseHttpMessageConverter()))
                .defaultStatusHandler(new OAuth2ErrorResponseErrorHandler()).build());
        return client;
    }

    /** The queue of one user's requests; it exists only while there are any. */
    private static final class Turn {
        final ReentrantLock lock = new ReentrantLock();
        int requests;                               // changed only inside ConcurrentHashMap.compute
        volatile ClientAuthorizationException failure;
    }

    /**
     * Spring's manager reads the stored tokens, refreshes and saves without a lock: two requests with an expired token
     * send the same refresh token twice, which the IdP takes for theft. Under the lock the second one reads the new
     * tokens. Spring stores them per user name, so that is what is locked. When a refresh fails, the requests that
     * waited for it fail with it instead of waiting for the same timeout one after another; the next one tries again.
     */
    static OAuth2AuthorizedClientManager oneAtATimePerUser(OAuth2AuthorizedClientManager manager) {
        ConcurrentHashMap<String, Turn> turns = new ConcurrentHashMap<>();
        return request -> {
            String user = request.getPrincipal().getName();
            Turn turn = turns.compute(user, (name, t) -> {
                t = t == null ? new Turn() : t;
                t.requests++;
                return t;
            });
            ClientAuthorizationException before = turn.failure;
            turn.lock.lock();
            try {
                if (turn.failure != before) {
                    throw turn.failure;
                }
                return manager.authorize(request);
            } catch (ClientAuthorizationException e) {
                turn.failure = e;
                throw e;
            } finally {
                turn.lock.unlock();
                turns.computeIfPresent(user, (name, t) -> --t.requests == 0 ? null : t);
            }
        };
    }

    /** JDK HttpClient with the "bff" SSL bundle (client certificate and CA) when one is configured. */
    static HttpClient httpClient(SslBundles bundles, Duration timeout) {
        HttpClient.Builder b = HttpClient.newBuilder().connectTimeout(timeout);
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
    RestClient orders(@Value("${app.orders-url}") String ordersUrl, @Value("${app.orders-timeout}") Duration timeout,
                      OAuth2AuthorizedClientManager manager, ObjectProvider<SslBundles> bundles) {
        OAuth2ClientHttpRequestInterceptor oauth = new OAuth2ClientHttpRequestInterceptor(manager);
        oauth.setClientRegistrationIdResolver(request -> "keycloak");
        JdkClientHttpRequestFactory http = new JdkClientHttpRequestFactory(httpClient(bundles.getIfAvailable(), timeout));
        http.setReadTimeout(timeout);
        return RestClient.builder().baseUrl(ordersUrl).requestFactory(http).requestInterceptor(oauth).build();
    }
}
