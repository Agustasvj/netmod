#!/usr/bin/env bash
set -euo pipefail

REMOTE="https://github.com/Agustasvj/netmod.git"
BRANCH="main"
MESSAGE="${1:-NetMod 2.3.2: connection stability (re-key limit, TLS bridge, liveness monitor, seamless reconnect, pooled DNS, QUIC reject)}"

cd "$(dirname "${BASH_SOURCE[0]}")"

# Make sure junk and secrets never get committed
touch .gitignore
for pattern in ".venv/" "__pycache__/" "*.pyc" "*.log" "config.json" "*.pem" "*.key" ".env"; do
    grep -qxF "$pattern" .gitignore || echo "$pattern" >> .gitignore
done

# Initialise the repo if needed
if [[ ! -d .git ]]; then
    git init -b "$BRANCH"
fi
git checkout -B "$BRANCH" >/dev/null 2>&1 || true

# Point origin at the repo
if git remote get-url origin >/dev/null 2>&1; then
    git remote set-url origin "$REMOTE"
else
    git remote add origin "$REMOTE"
fi

# Set a commit identity only if none is configured
git config user.name  >/dev/null || git config user.name  "Agustasvj"
git config user.email >/dev/null || git config user.email "Agustasvj@users.noreply.github.com"

# If the remote already has commits, rebase onto them instead of overwriting
if git ls-remote --exit-code --heads origin "$BRANCH" >/dev/null 2>&1; then
    git fetch origin "$BRANCH"
    git rev-parse HEAD >/dev/null 2>&1 || git reset --soft "origin/$BRANCH"
fi

git add -A
if git diff --cached --quiet; then
    echo "Nothing new to commit."
else
    git commit -m "$MESSAGE"
fi

if git ls-remote --exit-code --heads origin "$BRANCH" >/dev/null 2>&1; then
    git pull --rebase origin "$BRANCH"
fi

git push -u origin "$BRANCH"
echo "Pushed: ${REMOTE%.git}"
