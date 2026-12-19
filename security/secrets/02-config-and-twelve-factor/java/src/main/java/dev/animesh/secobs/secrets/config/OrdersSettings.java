/*
 * The orders settings. Secrets are required, validated without echoing them, and masked in toString().
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.config;

import jakarta.validation.constraints.NotBlank;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

/**
 * Bound from {@code orders.*}: {@code ORDERS_DB_PASSWORD} (relaxed binding) or a file
 * {@code orders.db-password} in the config tree imported by application.yaml.
 *
 * <p>{@code @NotBlank} on a missing secret is safe to report (the value is empty). A length rule as
 * {@code @Size(min = 16)} is not: Boot's failure analyzer prints {@code Value: "<the secret>"} for the
 * field that failed. So the length is checked here, and the message names only the property.
 */
@Validated
@ConfigurationProperties("orders")
public record OrdersSettings(
        @DefaultValue("127.0.0.1") String dbHost,
        @DefaultValue("orders") String dbUser,
        @NotBlank String dbPassword,
        @NotBlank String paymentsApiKey) {

    public static final int MIN_KEY_LENGTH = 16;

    public OrdersSettings {
        if (paymentsApiKey != null && !paymentsApiKey.isBlank() && paymentsApiKey.length() < MIN_KEY_LENGTH) {
            throw new IllegalArgumentException(
                    "orders.payments-api-key must be at least " + MIN_KEY_LENGTH + " characters");
        }
    }

    @Override
    public String toString() {
        return "OrdersSettings[dbHost=" + dbHost + ", dbUser=" + dbUser + ", dbPassword=******, paymentsApiKey=******]";
    }
}
