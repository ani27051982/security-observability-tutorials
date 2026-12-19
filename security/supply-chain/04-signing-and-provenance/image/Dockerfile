# The image that gets signed: a tiny busybox "orders" stand-in. RELEASE changes its content, so two
# releases have different digests (the test pushes a second one under the same tag to tamper with it).
# Author: Animesh Kumar Dubey
FROM busybox:1.37.0
ARG RELEASE=1.0.0
RUN echo "orders ${RELEASE}" > /release.txt
USER 65532
CMD ["cat", "/release.txt"]
