This folder holds the scheduler's scan image: `Dockerfile`, `Dockerfile.dockerignore` and `docker-entrypoint.sh`.

You do not need to build it yourself. `cdk deploy` builds it from your commit in AWS CodeBuild and pushes it to a private Amazon ECR repository in your account. See [Scan image](../README.md#scan-image).

The image:
- copies the repository source from the build context (no `git clone` inside the image), so the image matches one commit;
- uses `python:3.13-slim` from the ECR Public mirror of the Docker official images, pinned by digest;
- runs as the non-root user `screener` (uid 10001).

## Build it locally (optional)

The build context is the repository root. Run from there:
```
docker build -f usecases/scheduler/docker/Dockerfile -t screener-scheduler:local .
docker run --rm --entrypoint python -w /home/screener/service-screener-v2 screener-scheduler:local main.py --help
```

On an Arm machine (for example Apple silicon), the Dockerfile already builds `linux/amd64` (build argument `SCAN_PLATFORM`), which the Batch job needs.

The image runs `apt-get upgrade` on top of the pinned base, so each build takes the Debian security fixes released since the pin. The base digest still decides the Python version.

To run your own image in the scheduler, push it to a registry and set `SCREENER_IMAGE` before `cdk deploy`. Use the digest form, or a fixed version tag. A `latest` tag, or no tag, is refused at synth time.
```
export SCREENER_IMAGE="<registry>/<repository>@sha256:<digest>"
```

### Refreshing the base image pin (maintainers)

1. Read the new digest: `docker buildx imagetools inspect public.ecr.aws/docker/library/python:3.13-slim`.
2. In a pull request, replace the digest in the `FROM` line of `Dockerfile`.
3. Build once locally (above) and run `python main.py --help` in it.
4. Run `tests/test_scheduler_image_build.py` and `tests/test_scheduler_stack_iam.py`.

Users get the new base the next time they `git pull` and `cdk deploy`.

### Private Amazon ECR images in another repository

This applies only when you set `SCREENER_IMAGE` to a private ECR image. The image the stack builds already has pull access.

The stack pulls a `SCREENER_IMAGE` with `ecs.ContainerImage.from_registry`, which works for public registries as is. It does not give the Batch job's execution role any ECR rights. A private ECR image therefore fails with `CannotPullContainerError` until you grant pull access.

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
