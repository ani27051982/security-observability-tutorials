// A class the application really uses, whose readObject has a side effect: a deserialization "gadget".
// No library gadget chain is needed when the application's own classes do work while being read.
// Author: Animesh Kumar Dubey
package dev.animesh.secobs.owasp.a08.fixed;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.Serial;
import java.io.Serializable;
import java.nio.file.Files;
import java.nio.file.Path;

public class ReportExportJob implements Serializable {
    @Serial private static final long serialVersionUID = 1L;
    private final String outputPath;
    private final String content;

    public ReportExportJob(String outputPath, String content) {
        this.outputPath = outputPath;
        this.content = content;
    }

    /** Resumes an interrupted export after a restart: writes the report to its output path. */
    @Serial
    private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {
        in.defaultReadObject();
        Files.writeString(Path.of(outputPath), content);
    }
}
