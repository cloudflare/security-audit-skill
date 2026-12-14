# Security

Do not report a vulnerability in the skill in a public issue or PR.

## Report a vulnerability

Cloudflare's disclosure policy applies: https://www.cloudflare.com/disclosure. Use one of these private routes:

- HackerOne: https://hackerone.com/cloudflare
- Email security@cloudflare.com.
- GitHub private vulnerability reporting for this repository: [Report a vulnerability](https://github.com/cloudflare/security-audit-skill/security/advisories/new).

Include:

- The file and the commit or version of the skill.
- The harness and the operating system, if they matter.
- The steps to reproduce, with a small test repository or input if you can.
- The impact: what an attacker controls, and what they get.

## Scope

In scope: the scripts and the prompts of the skill. For example, a script that a target repository can make write outside its output directory, or a prompt that lets target text change the rules of the agent.

Out of scope: findings that the skill reports about other code. Report those to the owners of that code.
