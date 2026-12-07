# Scheduler scan image, built from this repository's own source.
# Build context is the repository root:
#   docker build -f usecases/scheduler/docker/Dockerfile -t screener-scheduler .
# The scheduler stack builds it the same way in AWS CodeBuild (see ../README.md).
#
# Base image: python:3.13-slim (the version CI tests), from the ECR Public mirror of the
# Docker official images, which avoids Docker Hub pull limits in CodeBuild. Pinned by
# the multi-arch index digest. To refresh it, read the new digest with
#   docker buildx imagetools inspect public.ecr.aws/docker/library/python:3.13-slim
# replace the digest below in a pull request, and rebuild once to check it.
FROM --platform=linux/amd64 public.ecr.aws/docker/library/python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

# jq: docker-entrypoint.sh checks CROSSACCOUNTS. curl and unzip only install the AWS CLI.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl unzip jq \
    && curl -sSfL "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" -o /tmp/awscliv2.zip \
    && unzip -q /tmp/awscliv2.zip -d /tmp \
    && /tmp/aws/install \
    && rm -rf /tmp/awscliv2.zip /tmp/aws \
    && apt-get purge -y curl unzip \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/* \
    && aws --version

# Run as a fixed non-root user. main.py writes its report into the source folder.
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin screener
WORKDIR /home/screener/service-screener-v2

COPY requirements.txt setup.py ./
RUN python3 -m pip install --no-cache-dir -r requirements.txt

COPY --chown=screener:screener . .
COPY usecases/scheduler/docker/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh \
    && chown screener:screener /home/screener/service-screener-v2

USER 10001:10001
WORKDIR /home/screener
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
