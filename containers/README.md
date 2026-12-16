# Running in a container

The skill reads code that you may not trust, with an agent that can run commands as you. Run the agent session in a disposable container or VM, not on your host. This directory holds a small Docker or Podman setup for that: on Windows, use Docker in WSL2. This is trivial to port to [Cloudflare Containers](https://developers.cloudflare.com/containers/).

A container reduces the risk but is not a hard boundary: it shares the host kernel. A VM is stronger.

## Build

From the root of this repository, with the harness that you use (pin a version):

```bash
docker build -f containers/Dockerfile -t security-audit --build-arg HARNESS_NPM=opencode-ai .
```

`HARNESS_NPM` takes an npm package, for example `opencode-ai`, `@anthropic-ai/claude-code`, or `@openai/codex`. For a harness that is not on npm, extend the image: `FROM security-audit`, then `USER root`, the install command, and `USER node`. `EXTRA_PACKAGES` adds Debian packages, for example `python3` for the Python eval of an OMP driver. The image holds Node 22, git, the skill in `/opt/security-audit`, and no credentials. It sets `SECURITY_AUDIT_CONTAINER=1`, so `advise.cjs` does not warn that it runs on the host.

## Run

```bash
mkdir -p ~/audits
containers/run.sh ~/src/target ~/audits/target -- opencode
```

`run.sh <repo-path> <output-dir> [-- command]` mounts the repository read-only at `/audit/repo` and the output directory read-write at `/audit/out`. Without a command, it starts a shell. Ask the agent to audit `/audit/repo` and to write to `/audit/out`. The session starts in an empty `HOME`, outside the repository, so the repository's agent instructions and harness settings do not load. Each start copies the skill, read-only, into the skills directory of each harness in that `HOME`. Give a normal clone as the repository, not a git worktree: the `.git` file of a worktree points outside the mount.

What it sets, and why:

| Setting | Why |
|---------|-----|
| `--read-only`, tmpfs `/tmp` and `HOME` | Nothing in the image changes; the harness state goes when the container stops |
| bind mount of the repository with `readonly` | The agent cannot change the code under audit |
| no host home, no `~/.config`, no Docker socket | The agent sees no keys, logins, or settings of yours; the socket would give root on the host. `run.sh` refuses a repository or output directory that is or holds your home directory |
| `--cap-drop ALL`, `--security-opt no-new-privileges`, `--user` your uid | No root powers in the container; the output files are yours |
| `--pids-limit`, `--memory`, `--cpus` | A runaway process cannot take the host down |
| `--env NAME` for each name in `SECURITY_AUDIT_ENV` | Only the model login that you name goes in, by name, so the value is not on the command line. The default is `ANTHROPIC_API_KEY OPENAI_API_KEY` |

The header of `run.sh` lists what you can change: the engine (`CONTAINER_ENGINE=podman`), the image, the limits, and the network. With rootless Docker, set `SECURITY_AUDIT_USER=0:0`: root in a rootless container is your user on the host. Podman gets `--userns=keep-id`. When your uid has no user in the image (for example 501 on macOS), `os.userInfo()` throws in the container. OpenCode 1.19.6 and Claude Code 2.1.346 still start; if your harness does not, set `SECURITY_AUDIT_USER=1000:1000` on Docker Desktop, which maps file ownership (on Linux, the output directory must then be writable by uid 1000).

In this container kit, Codex reviewers cannot start their own sandbox (Docker blocks user namespaces), so the Codex harness does not work here yet. Use OpenCode or Claude Code in the container.

Harness settings that are not secret (a model, a provider) go in through an environment variable that you name, or in an image that extends this one. Do not mount your harness configuration directory: it holds your logins and the settings of other projects.

## Network

The container uses the default bridge network: it can reach the internet, not only your model provider. Plain Docker cannot allow only some hosts. To restrict it, put an egress proxy or a firewall in front of it and pass that network with `SECURITY_AUDIT_NETWORK`. That part is your setup.

## Target code (six-phase audit)

The unit review and the diff review run no target code. The six-phase audit can reproduce findings only in a sandbox for target code (`Universal execution safety` in `SKILL.md`). This kit does not build that sandbox. Run target code in a separate sandbox, not in the agent container, and do not give the agent container the Docker socket to start one. That sandbox needs `--network none`, the target read-only, a tmpfs scratch directory, `--cap-drop ALL`, `--security-opt no-new-privileges`, and limits for each runtime. Without it, no finding of the six-phase audit reaches `confirmed`.
