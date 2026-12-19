/*
 * REST API: GET /rules?scale=60 (the generated rules) and GET /detection?burn_rate=20.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.slo.burnrate;

import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class RulesController {

    private final Spec spec;

    public RulesController(Spec spec) {
        this.spec = spec;
    }

    @GetMapping(value = "/rules", produces = MediaType.TEXT_PLAIN_VALUE)
    public String rules(@RequestParam(defaultValue = "1") int scale) {
        if (scale < 1 || scale > 3600) {
            throw new IllegalArgumentException("scale must be 1..3600");
        }
        return BurnRateRules.render(spec, scale);
    }

    @GetMapping("/detection")
    public Map<String, Object> detection(@RequestParam("burn_rate") double burnRate) {
        if (burnRate <= 0 || burnRate > 1000) {
            throw new IllegalArgumentException("burn_rate must be in (0, 1000]");
        }
        return Simulator.detection(spec, burnRate, 3 * 1440);
    }

    @GetMapping("/healthz")
    public Map<String, String> health() {
        return Map.of("status", "ok");
    }

    @ExceptionHandler(IllegalArgumentException.class)
    @ResponseStatus(HttpStatus.UNPROCESSABLE_CONTENT)
    Map<String, String> invalid(IllegalArgumentException e) {
        return Map.of("error", e.getMessage());
    }
}
