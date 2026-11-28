#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")"
root="$(pwd)"
exec 9>refresh.lock
flock -n 9 || exit 0
export GIT_SSH_COMMAND="ssh -F /dev/null -i $root/deploy-key -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$root/github-known-hosts"
export CYGON_TRIGGER="${1:-hetzner-cron}"
checkout="$(mktemp -d "$root/run.XXXXXXXX")"
trap 'rm -rf -- "$checkout"' EXIT
git clone --quiet --depth 1 --single-branch --branch hacks-feed git@github.com:Jesuslikex/cygon-site.git "$checkout"
python3 -B scripts/publish_hacks.py "$checkout/hacks.json"
git -C "$checkout" add hacks.json incident-preview-index.json
git -C "$checkout" -c user.name="Cygon VPS" -c user.email="cygon-vps@users.noreply.github.com" commit --quiet -m "Refresh crypto hacks $(date -u +%FT%TZ) [$CYGON_TRIGGER]"
git -C "$checkout" push --quiet origin HEAD:refs/heads/hacks-feed
