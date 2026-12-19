/*
 * One fleet instance: work.latency as an SLO-bucket histogram (aggregatable) and as client-side percentiles (not).
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.metrics.histograms;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class HistogramsApplication {

    public static void main(String[] args) {
        SpringApplication.run(HistogramsApplication.class, args);
    }
}
