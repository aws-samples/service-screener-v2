# Use a Screener base image, pinned by digest (or pass --build-arg BASE_IMAGE=<your base image>@sha256:...)
# Note: this default is screener-scheduler-base:latest as published, which is NOT the
# base inside the stack's pinned DEFAULT_SCREENER_IMAGE (see README "Refreshing the pinned image").
ARG BASE_IMAGE=yingtingaws/screener-scheduler-base@sha256:8a09e5c439c72724a7c7d6b83d36bd3ff1c7c6ed16d2e1bdb945eaf1256dd164
FROM ${BASE_IMAGE}

RUN cd service-screener-v2

# Copy the script
COPY docker-entrypoint.sh /tmp/docker-entrypoint.sh

# Make the script executable
RUN chmod +x /tmp/docker-entrypoint.sh

# Set the CMD to run the script
RUN cat /tmp/docker-entrypoint.sh
ENTRYPOINT ["/tmp/docker-entrypoint.sh"]