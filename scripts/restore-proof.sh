#!/usr/bin/env bash
# restore-proof.sh: proves `owlid backup restore` brings back a conversation
# an agent can resume. For each agent (Claude Code, Codex) it starts a real
# session that is told two facts, backs it up, deletes the session file,
# checks the agent can no longer resume it, restores it with owlid, resumes
# it and checks the agent still knows both facts.
#
# usage: scripts/restore-proof.sh [path/to/owlid] [claude|codex ...]
# It runs real agent sessions (a few cents of tokens). Backups go to a
# temporary OWLID_HOME; only the test sessions are deleted and restored.
set -u
OWLID=${1:-owlid}
shift || true
AGENTS=${*:-claude codex}
WORK=$(mktemp -d)
export OWLID_HOME="$WORK/owlid"
mkdir -p "$OWLID_HOME" "$WORK/project"
cd "$WORK/project" || exit 1
CODE=$((RANDOM % 9000 + 1000))
TREE=$(shuf -n1 -e cedar maple willow birch sequoia juniper)
TELL="Please remember two details for later in this conversation: my locker number is $CODE and my favorite tree is the $TREE. Reply only with OK."
ASK="What is my locker number and my favorite tree? Answer in one short sentence."
fails=0

check() { # name, answer
	if grep -q "$CODE" <<<"$2" && grep -qi "$TREE" <<<"$2"; then
		echo "PASS  $1: the restored conversation remembers $CODE and $TREE"
	else
		echo "FAIL  $1: answer was: $2"
		fails=$((fails + 1))
	fi
}

for agent in $AGENTS; do
	case $agent in
	claude)
		sid=$(claude -p "$TELL" --model sonnet --output-format json | sed -n 's/.*"session_id":"\([^"]*\)".*/\1/p')
		[ -n "$sid" ] || { echo "FAIL  claude: no session started"; fails=$((fails + 1)); continue; }
		file=$(find "$HOME/.claude/projects" -name "$sid.jsonl" | head -1)
		"$OWLID" backup now >/dev/null
		rm -f "$file"
		rm -rf "${file%.jsonl}"
		if claude -p "$ASK" --resume "$sid" --model sonnet >/dev/null 2>&1; then
			echo "FAIL  claude: still resumable after the file was deleted"; fails=$((fails + 1)); continue
		fi
		"$OWLID" backup restore "$sid" || { fails=$((fails + 1)); continue; }
		check "claude $sid" "$(claude -p "$ASK" --resume "$sid" --model sonnet 2>&1)"
		;;
	codex)
		out=$(codex exec --skip-git-repo-check "$TELL" 2>&1)
		sid=$(sed -n 's/^session id: *//p' <<<"$out" | head -1 | tr -d '\r')
		[ -n "$sid" ] || { echo "FAIL  codex: no session started"; fails=$((fails + 1)); continue; }
		file=$(find "${CODEX_HOME:-$HOME/.codex}/sessions" -name "rollout-*$sid.jsonl" | head -1)
		"$OWLID" backup now >/dev/null
		rm -f "$file"
		if codex exec --skip-git-repo-check resume "$sid" "$ASK" >/dev/null 2>&1; then
			echo "FAIL  codex: still resumable after the file was deleted"; fails=$((fails + 1)); continue
		fi
		"$OWLID" backup restore "$sid" || { fails=$((fails + 1)); continue; }
		check "codex $sid" "$(codex exec --skip-git-repo-check resume "$sid" "$ASK" 2>/dev/null)"
		;;
	esac
done
rm -rf "$WORK"
exit $((fails > 0))
