/*
 * Orders service: settings from env vars, a config tree of secret files, validated before the app starts.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.config;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

@SpringBootApplication
@EnableConfigurationProperties(OrdersSettings.class)
public class OrdersApplication {

    public static void main(String[] args) {
        SpringApplication.run(OrdersApplication.class, args);
    }
}
