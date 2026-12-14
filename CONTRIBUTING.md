# Contributing

This file tells you how to test a change and what we merge. Do not report a vulnerability in the skill in a public issue. See [SECURITY.md](SECURITY.md).

## How the skill is laid out

The installable skill is in `skills/security-audit/`. Everything that an agent loads at run time must stay in that directory. The table in the README (`For agents`, [Files](README.md#files)) gives the purpose of each file. `containers/` holds the Docker kit, and `bench/` holds the benchmark for diff review mode.

## Run the tests

You need Node.js 18 or later, git, and Python 3. CI uses Node.js 20 and 22. The scripts have no dependencies, so there is no install step.

Run these commands from the repository root. The tests make git repositories. An empty git config keeps your own settings (for example commit signing or hooks) out of them. The parentheses keep that setting out of your shell.

```sh
(
export GIT_CONFIG_GLOBAL="$(mktemp)" GIT_CONFIG_NOSYSTEM=1
node .github/check-chars.cjs
node --test skills/security-audit/*.test.cjs
python3 -B skills/security-audit/delegate/omp-source.test.py
node --test skills/security-audit/diff-review/*.test.cjs skills/security-audit/unit-review/*.test.cjs
node --test skills/security-audit/deps/*.test.cjs skills/security-audit/delegate/*.test.cjs
)
```

These are the commands of `.github/workflows/tests.yml`. On Windows, CI runs only `node --test skills/security-audit/*.test.cjs`.

## What we merge

We merge a PR when it fixes the issue at its root, has tests that fail on `main`, fits the current layout, and adds nothing unrelated. We also merge a PR that needs only minor changes. Otherwise we fix the issue ourselves and close the PR. The fix names the valid report. See issue [#222](https://github.com/cloudflare/security-audit-skill/issues/222).

- Keep each PR to one change.
- Add tests that fail on `main` and pass with your change. Give the commands that you ran in the PR.
- Do not add raw bidirectional or invisible characters. `node .github/check-chars.cjs` finds them in the files that git tracks, so run it after `git add`. In a test, write such a character as an escape, for example `\u202e`.

## New attack-class or companion content

Open an issue first. Describe the class and the code that it applies to. Then send the PR.

The content must use the current format:

- A `Path signals:` line and a `Signals:` line under the title of each companion file, and a `Signals:` line under the heading of each attack-class section, and under each block of "More attack classes". A "More to check" bullet of `ATTACK-CLASSES.md` has an indented `Signals:` line. The words of these lines select the content for a packet.
- The byte caps in `COMPANION_LIMITS` of `skills/security-audit/attack-classes.cjs`. A packet drops the section with the lowest score when the text is too long.

`skills/security-audit/attack-classes.test.cjs` checks the `Signals:` lines and the caps.

Text that more than one prompt holds is in `skills/security-audit/prompt-parts.md`. Each shared text has one source. A prompt uses a part by its `{{NAME}}` placeholder. Do not copy the text of a part into another file. A test in `attack-classes.test.cjs` fails when you do.
