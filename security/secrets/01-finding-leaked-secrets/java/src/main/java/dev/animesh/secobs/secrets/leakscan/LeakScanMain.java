/*
 * CLI: java -jar ... <history.json> <head.json> [.gitleaksignore] -> prints the triage, exit 1 if anything leaked.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.leakscan;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

public final class LeakScanMain {

    private LeakScanMain() {
    }

    public static void main(String[] args) throws IOException {
        System.exit(run(args, System.out));
    }

    static int run(String[] args, PrintStream out) throws IOException {
        if (args.length < 2) {
            out.println("usage: LeakScanMain <history-report.json> <head-report.json> [.gitleaksignore]");
            return 2;
        }
        var ignored = args.length > 2 ? Triage.readIgnore(Path.of(args[2])) : java.util.Set.<String>of();
        List<Finding> history = Triage.gate(GitleaksReport.parse(Files.readString(Path.of(args[0])), ""), ignored);
        List<Finding> head = GitleaksReport.parse(Files.readString(Path.of(args[1])), "");
        List<Triage.Exposure> exposures = Triage.triage(history, head);
        for (Triage.Exposure e : exposures) {
            out.printf("%-7s %-24s %-20s %s%n", e.live() ? "LIVE" : "HISTORY", e.rule(), String.join(",", e.files()),
                    e.action());
        }
        long live = exposures.stream().filter(Triage.Exposure::live).count();
        out.printf("%d secret(s) committed, %d still in HEAD%n", exposures.size(), live);
        return exposures.isEmpty() ? 0 : 1;
    }
}
