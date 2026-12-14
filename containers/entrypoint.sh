#!/bin/sh
# Copy the skill, read-only, into the skills directory of each supported harness under HOME, then run the command.
set -eu
for dir in .config/opencode/skills .claude/skills .codex/skills .omp/agent/skills; do
  mkdir -p "$HOME/$dir"
  if [ ! -e "$HOME/$dir/security-audit" ]; then
    cp -R /opt/security-audit "$HOME/$dir/security-audit"
    chmod -R a-w "$HOME/$dir/security-audit"
  fi
done
exec "$@"
