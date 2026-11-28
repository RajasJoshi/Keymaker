#!/usr/bin/env python3
"""PreToolUse hook: Claude must never commit, push, tag or otherwise write git history.

The project owner does every commit themselves (see CLAUDE.md). The deny rules
in .claude/settings.json catch the usual spellings (`git commit ...`); this hook
reads the whole command text so other spellings are caught too:
`git -C dir commit`, `git -c k=v push`, `git 'commit'`, `/usr/bin/git commit`,
`cd x && git commit`, `$(git commit)`, `sh -c "git commit"`.

Exit 2 blocks the call and shows the message to Claude. Exit 0 lets the normal
permission flow decide. It is a guardrail against mistakes, not a security
boundary: a git alias (`git ci`) or a script that runs git cannot be seen here.
"""

import json
import os
import shlex
import sys

# Subcommands that create commits, rewrite history, publish, or produce patches.
BLOCKED = {
    "commit", "commit-tree", "push", "merge", "rebase", "cherry-pick", "revert",
    "am", "pull", "format-patch", "send-email", "update-ref", "filter-branch",
    "replace", "notes",
}
# `git tag` is allowed only for listing.
TAG_LIST_FLAGS = {"-l", "--list", "-n", "--contains", "--no-contains", "--points-at",
                  "--merged", "--no-merged", "--sort", "--format", "-v", "--verify"}
# GitHub CLI actions that commit or publish on the owner's behalf.
GH_BLOCKED = {("pr", "create"), ("pr", "merge"), ("release", "create"), ("repo", "sync")}

# git global options that take a separate value: skip the value too.
GIT_OPTS_WITH_VALUE = {"-C", "-c", "--git-dir", "--work-tree", "--namespace",
                       "--exec-path", "--config-env", "--super-prefix"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "eval"}
SEPARATORS = {";", "&&", "||", "|", "|&", "&", "(", ")", "\n", "$(", "`"}


def tokens(text: str) -> list[str]:
    lex = shlex.shlex(text, posix=True, punctuation_chars=";&|()`$")
    lex.whitespace_split = True
    lex.commenters = ""
    try:
        return list(lex)
    except ValueError:  # unbalanced quotes: fall back to a plain split
        return text.split()


def git_problem(args: list[str]) -> str | None:
    i = 0
    while i < len(args) and args[i].startswith("-"):
        opt = args[i].split("=", 1)[0]
        i += 2 if (opt in GIT_OPTS_WITH_VALUE and "=" not in args[i]) else 1
    if i >= len(args):
        return None
    sub, rest = args[i], args[i + 1:]
    if sub in BLOCKED:
        return f"git {sub}"
    if sub == "tag" and rest and not any(a.split("=", 1)[0] in TAG_LIST_FLAGS for a in rest):
        return "git tag (creating or deleting tags)"
    return None


def scan(text: str, depth: int = 0) -> str | None:
    toks = tokens(text)
    # Split into simple commands at shell separators.
    cmds, cur = [], []
    for t in toks:
        if t in SEPARATORS or set(t) <= set(";&|()`$"):
            if cur:
                cmds.append(cur)
            cur = []
        else:
            cur.append(t)
    if cur:
        cmds.append(cur)

    for cmd in cmds:
        runs_shell = False
        for j, word in enumerate(cmd):
            prog = os.path.basename(word)
            if prog == "git":
                if (problem := git_problem(cmd[j + 1:])):
                    return problem
            elif prog == "gh" and len(cmd) > j + 2 and (cmd[j + 1], cmd[j + 2]) in GH_BLOCKED:
                return f"gh {cmd[j + 1]} {cmd[j + 2]}"
            # A string handed to a shell (sh -c "...", bash -lc "...", eval "...")
            # is itself a command line: look inside it. Other quoted text, such
            # as a grep pattern, is not run and is left alone.
            if prog in SHELLS:
                runs_shell = True
            elif runs_shell and depth < 3 and " " in word:
                if (problem := scan(word, depth + 1)):
                    return problem
    return None


def main() -> int:
    try:
        data = json.load(sys.stdin)
    except json.JSONDecodeError:
        return 0
    command = (data.get("tool_input") or {}).get("command") or ""
    problem = scan(command)
    if problem:
        print(
            f"Blocked: {problem}. In this repository Claude never commits, pushes, tags, "
            "merges, rebases or makes patches; the owner does all git history changes "
            "themselves (CLAUDE.md). Leave the changes in the working tree and list the "
            "changed files instead.",
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
