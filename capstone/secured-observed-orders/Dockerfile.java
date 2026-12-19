# The Java orders service image: the jar built by `mvn package` on a pinned JRE, as a non-root user.
# Author: Animesh Kumar Dubey
FROM eclipse-temurin:21.0.13_9-jre-noble
RUN useradd --uid 10001 --no-create-home app
COPY java/target/orders.jar /app/orders.jar
USER 10001
EXPOSE 8080
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "/app/orders.jar"]
