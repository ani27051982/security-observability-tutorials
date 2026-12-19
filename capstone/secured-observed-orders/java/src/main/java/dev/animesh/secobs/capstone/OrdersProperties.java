/*
 * Settings (environment variables in application.properties): the issuer, the audience, the abuse
 * guard's limits, and whether fault injection exists at all.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.capstone;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("orders")
public record OrdersProperties(String issuer, String audience, String jwksUri, boolean faultsEnabled,
                               int abuseMaxFailures, long abuseWindowS, long abuseLockS) { }
