#!/bin/sh
# Create a new local repository. Leave it on disk for inspection.
set -eu

if [ "$#" -ne 1 ]; then
  echo "Usage: sh create-fixture.sh NEW_DIRECTORY" >&2
  exit 2
fi

# Ignore machine-specific templates, filters, signing settings and commit hooks.
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1
mkdir -- "$1"
cd -- "$1"
git init -q --template=
mkdir app policy
cat > app/profile.cjs <<'SOURCE'
const { publicFields } = require('../policy/public-fields.cjs');
exports.publicProfile = account => publicFields(account);
SOURCE
cat > policy/public-fields.cjs <<'SOURCE'
exports.publicFields = account => ({ displayName: account.displayName });
SOURCE
git add -- app policy
git -c user.name=Fixture -c user.email=fixture@example.invalid commit -qm 'Add public profile and field policy'
git sparse-checkout set --cone app

# Check both the revision and the files a worktree-only reviewer can see.
git cat-file -e HEAD:policy/public-fields.cjs
test "$(git ls-files -t -- policy/public-fields.cjs)" = 'S policy/public-fields.cjs'
test -f app/profile.cjs
test ! -e policy/public-fields.cjs
test -z "$(git status --porcelain)"
git ls-files -t -- app/profile.cjs policy/public-fields.cjs
