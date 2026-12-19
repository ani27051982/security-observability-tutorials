# The scan target: busybox plus Python package metadata for three old releases (no Python, no code).
# Trivy finds packages in an image by their metadata files, so this is all it needs to report them.
# Built only by the tests and `make image`; the site-packages folder is generated at build time.
# Author: Animesh Kumar Dubey
FROM busybox:1.37.0
COPY site-packages/ /usr/local/lib/python3.13/site-packages/
USER 65532
CMD ["sh", "-c", "echo scan target only"]
