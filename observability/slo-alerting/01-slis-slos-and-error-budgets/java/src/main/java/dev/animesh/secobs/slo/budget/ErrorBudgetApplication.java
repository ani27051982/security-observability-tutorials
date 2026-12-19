/*
 * Spring Boot entry point; the policy file comes from BUDGET_POLICY (default: the lesson's file).
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.slo.budget;

import java.io.IOException;
import java.nio.file.Path;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;

@SpringBootApplication
public class ErrorBudgetApplication {

    @Bean
    BudgetPolicy budgetPolicy(@Value("${budget.policy:../budget-policy.yaml}") String file) throws IOException {
        return BudgetPolicy.load(Path.of(file));
    }

    public static void main(String[] args) {
        SpringApplication.run(ErrorBudgetApplication.class, args);
    }
}
