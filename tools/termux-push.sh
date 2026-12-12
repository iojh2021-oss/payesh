#!/data/data/com.termux/files/usr/bin/sh
# Push this project to GitHub from Termux (keeps the existing repo history; the token is never stored in .git/config).
# Usage:  sh tools/termux-push.sh "commit message"
# Needs a GitHub token (fine-grained: Contents read+write for iojh2021-oss/payesh; classic: scope "repo").
# Optional: export GH_TOKEN=... first, otherwise you are asked (input is hidden).
set -e
REPO="iojh2021-oss/payesh"
BRANCH="main"
MSG="${1:-Update}"
SRC="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$HOME/payesh-repo"

command -v git >/dev/null 2>&1 || { echo "git missing: pkg install git"; exit 1; }

TOKEN_FILE="$HOME/.gh_token"   # saved once (chmod 600, private to Termux); delete it to forget the token
if [ -z "$GH_TOKEN" ] && [ -f "$TOKEN_FILE" ]; then GH_TOKEN="$(cat "$TOKEN_FILE")"; fi
if [ -z "$GH_TOKEN" ]; then
  printf 'GitHub token (hidden): '
  stty -echo; read -r GH_TOKEN; stty echo; echo
  if [ -n "$GH_TOKEN" ]; then
    printf 'Save it for next time? [y/N] '
    read -r ANS
    case "$ANS" in y|Y) umask 077; printf '%s' "$GH_TOKEN" > "$TOKEN_FILE"; echo "saved in $TOKEN_FILE" ;; esac
  fi
fi
[ -n "$GH_TOKEN" ] || { echo "no token"; exit 1; }
export GH_TOKEN

ASK="$(mktemp)"
trap 'rm -f "$ASK"' EXIT
cat > "$ASK" <<'ASKEOF'
#!/bin/sh
case "$1" in *sername*) echo x-access-token ;; *) echo "$GH_TOKEN" ;; esac
ASKEOF
chmod 700 "$ASK"
g() { GIT_ASKPASS="$ASK" GIT_TERMINAL_PROMPT=0 git "$@"; }

# 1) a real clone, so history and the av-db / release setup stay intact
if [ ! -d "$WORK/.git" ]; then g clone "https://github.com/$REPO.git" "$WORK"; fi
cd "$WORK"
git remote set-url origin "https://github.com/$REPO.git"
git checkout "$BRANCH" 2>/dev/null || git checkout -b "$BRANCH"
g pull --ff-only origin "$BRANCH" || { echo "pull failed: fix the repo state in $WORK first"; exit 1; }

# 2) make the clone equal to this folder (deleted files are removed too), unless we already are in the clone
if [ "$SRC" != "$WORK" ]; then
  find "$WORK" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
  # never copy the source folder's own .git (it would overwrite the clone's history)
  (cd "$SRC" && tar cf - --exclude=./.git .) | (cd "$WORK" && tar xf -)
fi

# 3) commit and push
git config user.name  >/dev/null 2>&1 || git config user.name  "payesh"
git config user.email >/dev/null 2>&1 || git config user.email "payesh@users.noreply.github.com"
git add -A
if git diff --cached --quiet; then echo "nothing changed"; exit 0; fi
git commit -q -m "$MSG"
g push origin "$BRANCH"
echo "Pushed. Build: https://github.com/$REPO/actions"
