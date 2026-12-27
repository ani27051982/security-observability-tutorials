// Lesson 05 (Java): the client credentials wiring. OAuth2AuthorizedClientManager caches the token and gets
// a new one when less than clock-skew (30 s) is left; the RestClient interceptor adds it to every call and,
// on a 401 from the API, drops the cached token so the next call fetches a fresh one.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.oauth.clientcredentials;

import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.http.converter.FormHttpMessageConverter;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.InMemoryOAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProviderBuilder;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2ClientCredentialsGrantRequest;
import org.springframework.security.oauth2.client.endpoint.RestClientClientCredentialsTokenResponseClient;
import org.springframework.security.oauth2.client.http.OAuth2ErrorResponseErrorHandler;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.client.OAuth2ClientHttpRequestInterceptor;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.client.RestClient;

@Configuration
public class ClientConfig {
    static final String REGISTRATION = "reporting";

    /** Counts the token requests that reach the identity provider (the /report endpoint shows it). */
    static final class CountingTokenClient implements OAuth2AccessTokenResponseClient<OAuth2ClientCredentialsGrantRequest> {
        final RestClientClientCredentialsTokenResponseClient inner = new RestClientClientCredentialsTokenResponseClient();
        final AtomicInteger calls = new AtomicInteger();

        /** Spring's token request with a timeout: its own has none. */
        CountingTokenClient(Duration timeout) {
            inner.setRestClient(RestClient.builder().requestFactory(http(timeout))
                    .messageConverters(List.of(new FormHttpMessageConverter(), new OAuth2AccessTokenResponseHttpMessageConverter()))
                    .defaultStatusHandler(new OAuth2ErrorResponseErrorHandler()).build());
        }

        @Override
        public org.springframework.security.oauth2.core.endpoint.OAuth2AccessTokenResponse getTokenResponse(
                OAuth2ClientCredentialsGrantRequest request) {
            calls.incrementAndGet();
            return inner.getTokenResponse(request);
        }
    }

    static JdkClientHttpRequestFactory http(Duration timeout) {
        JdkClientHttpRequestFactory http = new JdkClientHttpRequestFactory(HttpClient.newBuilder().connectTimeout(timeout).build());
        http.setReadTimeout(timeout);
        return http;
    }

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    ClientRegistrationRepository registrations(@Value("${app.token-url}") String tokenUrl,
                                               @Value("${app.client-id}") String clientId,
                                               @Value("${app.client-secret}") String secret) {
        return new InMemoryClientRegistrationRepository(ClientRegistration.withRegistrationId(REGISTRATION)
                .clientId(clientId).clientSecret(secret)
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .tokenUri(tokenUrl)
                .build()); // no scope: the client's default scopes (orders.read for reporting-job)
    }

    @Bean
    OAuth2AuthorizedClientService authorizedClients(ClientRegistrationRepository registrations) {
        return new InMemoryOAuth2AuthorizedClientService(registrations);
    }

    @Bean
    CountingTokenClient tokenClient(@Value("${app.timeout}") Duration timeout) {
        return new CountingTokenClient(timeout);
    }

    @Bean
    AuthorizedClientServiceOAuth2AuthorizedClientManager clientManager(ClientRegistrationRepository registrations,
            OAuth2AuthorizedClientService service, CountingTokenClient tokenClient, Clock clock,
            @Value("${app.clock-skew}") Duration skew) {
        AuthorizedClientServiceOAuth2AuthorizedClientManager manager =
                new AuthorizedClientServiceOAuth2AuthorizedClientManager(registrations, service);
        manager.setAuthorizedClientProvider(OAuth2AuthorizedClientProviderBuilder.builder()
                .clientCredentials(c -> c.accessTokenResponseClient(tokenClient).clockSkew(skew).clock(clock))
                .build());
        return manager;
    }

    @Bean
    RestClient ordersClient(@Value("${app.orders-url}") String ordersUrl, @Value("${app.timeout}") Duration timeout,
                            AuthorizedClientServiceOAuth2AuthorizedClientManager manager,
                            OAuth2AuthorizedClientService service) {
        OAuth2ClientHttpRequestInterceptor oauth = new OAuth2ClientHttpRequestInterceptor(manager);
        oauth.setClientRegistrationIdResolver(request -> REGISTRATION);
        oauth.setAuthorizationFailureHandler(OAuth2ClientHttpRequestInterceptor.authorizationFailureHandler(service));
        return RestClient.builder().baseUrl(ordersUrl).requestFactory(http(timeout)).requestInterceptor(oauth).build();
    }

    /** This job's own endpoints are for operators on the same host; lesson 04 shows how to protect an API. */
    @Bean
    SecurityFilterChain security(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(a -> a.anyRequest().permitAll()).csrf(c -> c.disable());
        return http.build();
    }
}
