# An image for one audit session: Node, git, the skill, and optionally one coding-agent harness.
# No credentials are in the image. run.sh passes them in at run time by name.
#
# Build from the root of the repository:
#   docker build -f containers/Dockerfile -t security-audit .
#   docker build -f containers/Dockerfile -t security-audit --build-arg HARNESS_NPM=opencode-ai .
FROM node:22-slim

# Extra Debian packages, for example python3 for the Python eval of an OMP driver (DELEGATION.md).
ARG EXTRA_PACKAGES=""
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git $EXTRA_PACKAGES \
 && rm -rf /var/lib/apt/lists/*

# One harness from npm, for example opencode-ai, @anthropic-ai/claude-code, or @openai/codex. Pin a version.
ARG HARNESS_NPM=""
RUN if [ -n "$HARNESS_NPM" ]; then npm install -g $HARNESS_NPM && npm cache clean --force; fi

# The skill files, copied (not linked) so that they cannot change during an audit. The entrypoint copies them,
# read-only, into each harness skills directory under HOME, which run.sh mounts as an empty tmpfs.
COPY skills/security-audit /opt/security-audit
COPY containers/entrypoint.sh /usr/local/bin/security-audit-entrypoint
RUN chmod -R a+rX /opt/security-audit && chmod 755 /usr/local/bin/security-audit-entrypoint \
 && git config --system --add safe.directory /audit/repo

# advise.cjs reads this to know that it runs in a container.
ENV SECURITY_AUDIT_CONTAINER=1
USER node
WORKDIR /home/node
ENTRYPOINT ["/usr/local/bin/security-audit-entrypoint"]
CMD ["bash"]
