# Capstone

Author: Animesh Kumar Dubey

One service with everything from the other sections together, attacked and faulted in Docker Compose.

| Lesson | What you build | What the tests prove |
|---|---|---|
| [secured-observed-orders](secured-observed-orders/) | An orders API in Python and Java: OIDC resource server (Keycloak 26.8.3), input validation and security headers, an abuse guard, JSON logs with trace ids and PII redaction, RED metrics with exemplars, OTel traces through the Collector to Jaeger, logs to Loki, SLO burn-rate alerts in Prometheus; an attack script and a fault injector | 19 attacks (token tampering, IDOR, injection, brute force) are refused by both services and each is a security event in Loki with its trace in Jaeger and no PII; Keycloak locks the guessed account; injected errors and latency fire the right alert for the right service and leave error and slow traces, reachable from Prometheus exemplars |

Run it: `make test SECTION=capstone` and `make java SECTION=capstone` from the repository root, or
`make up`, `make attack` and `make faults` inside the lesson.
