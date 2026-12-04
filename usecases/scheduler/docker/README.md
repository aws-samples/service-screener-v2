This Docker image is currently hosted on yingtingaws/screener-scheduler repository. If you would like to update/ modify it, you can deploy it locally.

The scheduler stack pulls the image by digest, not by the `latest` tag, so a re-pushed tag never changes what runs in your account.

## Prerequisites
Install [Docker Desktop](https://www.docker.com/products/docker-desktop/) to set up Docker in your environment.

## Deployment Guide 
1. Fork this repository or download the Dockerfiles (base image is in ./docker-base-image folder)
2. After making changes to the Dockerfile, run the following commands
```
## Build the base image. SSV2_REF is the Service Screener commit SHA to bake in (required)
docker build --build-arg SSV2_REF=<commit sha> -t <docker username>/<repository>-base:<version> ./docker-base-image
## Build the scheduler image on top of your base image
docker build --build-arg BASE_IMAGE=<docker username>/<repository>-base:<version> -t <docker username>/<repository>:<version> .
## Run Docker 
docker run <docker username>/<repository>:<version>
## Push to your registry (Docker Hub or your own Amazon ECR)
docker push <docker username>/<repository>:<version>
## Read the pushed digest
docker inspect --format '{{index .RepoDigests 0}}' <docker username>/<repository>:<version>
```

If you would like to use your own Docker image, set `SCREENER_IMAGE` before `cdk deploy`. Use the digest form, or a fixed version tag. A `latest` tag, or no tag, is refused at synth time.
```
export SCREENER_IMAGE="<docker username>/<repository>@sha256:<digest>"
```

### About the pinned default image

The stack's default `DEFAULT_SCREENER_IMAGE` (in `src/infra/service_screener_automation/service_screener_automation_stack.py`) is `yingtingaws/screener-scheduler:latest` as published on 2024-10-14. The default `BASE_IMAGE` in `Dockerfile` is a different, later push of `yingtingaws/screener-scheduler-base`. So building from these Dockerfiles does not reproduce the image the stack runs. The pinned image holds Service Screener code from aws-samples `main` at `ccfb2c1` (2024-09-19), so it does not include later fixes.

### Refreshing the pinned image (maintainers)

1. Build the base image with `--build-arg SSV2_REF=<commit sha>` set to the release commit.
2. Build the scheduler image with `--build-arg BASE_IMAGE=<base image>@sha256:<base digest>`.
3. Push both, then read each digest with `docker inspect --format '{{index .RepoDigests 0}}' <image>`.
4. In a pull request, set `BASE_IMAGE` in `Dockerfile` to the new base digest and `DEFAULT_SCREENER_IMAGE` in the stack to the new scheduler digest, so the two match again.
5. Run `cdk synth` and the tests in `tests/test_scheduler_stack_iam.py`.

Users who do not want to wait for a refresh can build their own image and set `SCREENER_IMAGE`, as above.

### Private Amazon ECR images

The stack pulls the image with `ecs.ContainerImage.from_registry`, which works for public registries as is. It does not give the Batch job's execution role any ECR rights. A private ECR image therefore fails with `CannotPullContainerError` until you grant pull access.

After `cdk deploy`, find the job definition's execution role in the CloudFormation stack's resources (the `AWS::IAM::Role` whose logical ID starts with `ScreenerContainerExecutionRole`). Add this policy to it, with your Region, account and repository:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "ecr:GetAuthorizationToken",
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": [
        "ecr:BatchGetImage",
        "ecr:GetDownloadUrlForLayer"
      ],
      "Resource": "arn:aws:ecr:<region>:<account id>:repository/<repository>"
    }
  ]
}
```

`ecr:GetAuthorizationToken` has no resource-level permissions, so it must be on `*`. The other two are limited to your repository. The managed policy `AmazonECSTaskExecutionRolePolicy` also covers them, but on every repository. If the repository is in another account, its repository policy must also allow this role `ecr:BatchGetImage` and `ecr:GetDownloadUrlForLayer`.
