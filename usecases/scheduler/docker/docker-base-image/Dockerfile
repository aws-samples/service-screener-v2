# Use a base image with the necessary dependencies, pinned by digest
FROM --platform=linux/x86-64 python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

# Service Screener source to bake in. SSV2_REF must be a commit SHA (or a tag),
# so the image does not change when the branch moves.
ARG SSV2_REPO=https://github.com/aws-samples/service-screener-v2.git
ARG SSV2_REF

# Install dependencies
RUN apt-get update && apt-get install -y \
    curl unzip git jq && \
    rm -rf /var/lib/apt/lists/*

# Install AWS CLI
RUN curl "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" -o "awscliv2.zip" && \
    unzip awscliv2.zip && \
    ./aws/install && \
    rm -rf awscliv2.zip aws

RUN aws --version

# Set the working directory
WORKDIR /app

# Copy the application code
COPY . .

# Create a virtual environment and install dependencies
# RUN python3 -m venv .
RUN test -n "$SSV2_REF" || (echo "Pass --build-arg SSV2_REF=<commit sha>" && exit 1)
RUN python3 -m pip install --upgrade pip \
    && rm -rf service-screener-v2 \
    && git clone "$SSV2_REPO" service-screener-v2 \
    && cd service-screener-v2 \
    && git checkout --detach "$SSV2_REF" \
    && pip install -r requirements.txt
