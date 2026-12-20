# claude-guard

A [Claude Code](https://docs.claude.com/en/docs/claude-code) `PreToolUse` hook that stops the careless,
irreversible things **before** they run, and lets them through only when *you* say so.

One file, Python standard library only, no install step.

| Rule | Blocks |
|---|---|
| **R1** irrecoverable deletion | `rm`, `unlink`, `shred`, `find -delete`, `git clean -f`, `git reset --hard` / `checkout --` / `restore` on a dirty tree, `git stash drop`, `git branch -D`, force-push, Python `shutil.rmtree` / `os.remove` / `Path.unlink` ... of anything git cannot give back; formatting or overwriting a disk (`mkfs`, `dd of=/dev/sda`) |
| **R2** unversioned writes | `Write` / `Edit` / `NotebookEdit` and shell redirections, `tee`, `cp`, `mv`, `sed -i`, `dd of=` ... into a folder that is **not inside any git repository** |
| **R4** third parties | mail clients, `curl`/`wget` sending data to a non-local host, `gh pr\|issue\|release ... create/comment/merge...`, `git push`, `npm publish` / `twine upload` / `docker push` and the like, MCP tools named `send` / `post` / `publish` ... |

Free without asking: anything that does not exist yet; files git tracks and has no changes in (git gives
them back); `__pycache__`; scratch space such as `/tmp` (files you own); a directory the same command made
with `mktemp` (or Python code with `tempfile`); anything inside a git repository, or a folder the same command
turns into one with `git init` / `git clone` (for writes); loopback and private-network hosts.

## Install

```sh
git clone https://github.com/opsigna-works/claude-guard ~/claude-guard
python3 ~/claude-guard/claude_guard.py --print-settings
```

Paste the printed JSON into `~/.claude/settings.json` (or a project's `.claude/settings.json`). It is:

```json
{"hooks": {"PreToolUse": [{
  "matcher": "Bash|Write|Edit|MultiEdit|NotebookEdit|mcp__.*",
  "hooks": [{"type": "command", "command": "python3 /home/you/claude-guard/claude_guard.py"}]}]}}
```

Needs Linux or macOS, Python 3.8+ and `git` on the PATH. It does not work on Windows (WSL counts as Linux). The
tests have been run on Linux only (Python 3.8, 3.12 and 3.14); nobody has tried it on macOS yet.

Try it without Claude:

```sh
python3 claude_guard.py --check 'rm -rf ~/Documents'      # prints what it would block, exit 1 if anything
python3 claude_guard.py --check 'curl -d a=1 https://example.com' --cwd ~/some/dir
```

## How an OK works

When a rule fires, the call is denied and the model is told a six-character code, e.g. `OK 3fa9c1`. The model
shows you the command and asks. You type **`OK 3fa9c1` at the start of a line in your own next message**, and
the model repeats the call.

- The code is tied to the session and to the **exact** call (the `description` field aside). Change a letter
  and it is a new code.
- It only counts if *you typed it*: the transcript must show a human-origin message that was typed (or queued
  while the model was working). Pasted blocks, system reminders, messages from other sessions, task
  notifications and summaries do not count. If you type anything else afterwards, the old OK is void.
- It is spent on use. The exception: an R2-only denial gives one code **per folder**, valid for the rest of
  the session, so you are not asked for every file in a new project.
- A tool call that contains a code the guard has handed out is denied, and so is `tmux send-keys` /
  `claude --resume` together with an `OK <code>`: the model has no business typing your approval for you.

**Which Claude Code this works with.** Blocking uses the documented hook interface. Recognising *your* OK does
not: it reads fields of the session transcript (`origin.kind`, `promptSource`) that Anthropic does not document
and may change. They were checked in the terminal CLI, version 2.1.353; the desktop app, the web version, the IDE
extensions and `claude -p` have not been checked. Where the fields are missing the guard still blocks, but no OK is
ever accepted: run the command yourself in a terminal, or start a session with `CLAUDE_GUARD=0`.

## Configuration

Optional JSON, read from `$CLAUDE_GUARD_CONFIG`, else `~/.config/claude-guard/config.json`
(see `config.example.json`). A key you give **replaces** the default for that key.

| Key | Default | Meaning |
|---|---|---|
| `free_write_dirs` | `/tmp /var/tmp /dev /proc ~/.claude ~/.cache` | R2: writing here never needs an OK |
| `free_delete_dirs` | `/tmp /var/tmp` | R1: deleting files you own under these is fine |
| `allowed_hosts` | `[]` | R4: hosts (and subdomains) `curl`/`wget` may send data to. Loopback and private ranges are always allowed |
| `guard_git_push` | `true` | R4: treat `git push` as publishing |
| `state_dir` | `~/.cache/claude-guard` | where OK markers live (`$CLAUDE_GUARD_STATE` overrides) |

`CLAUDE_GUARD=0` in the environment switches the guard off for that session.

## What it sees, and what it does not

It **reads** what a command says; it never runs it. It looks through:

- `sudo`, `env`, `nice`, `timeout`, `time`, `flock`; `bash -c`, `eval`, `ssh host '...'`; `$( )` and backticks;
  heredocs, `<<<` and `echo '...' | bash`; `&&`, `;`, pipes and subshells
- `cd` / `pushd`, also when the `cd` fails or may not have run (`cd nope; rm -rf *` is checked where you really are)
- simple `VAR=...` assignments, globs (also `**`) and `{a,b}`
- the command that `find -exec` and `xargs` run
- Python given with `-c`, on stdin or as a `script.py`, parsed with `ast`, including the commands it starts with
  `subprocess` / `os.system`

A path it cannot resolve (an unset variable, the output of a command, a Python variable) is treated as "cannot
see" and a **deletion** of it is denied. Write the full path, or get an OK.

Not seen, on purpose or for lack of effort:

- **overwriting**: `> file`, `mv a b` or `truncate` on a file inside a git repository pass, even if it had
  uncommitted changes
- shell scripts run from a file, `curl ... | bash`, `make` / `npm run` targets, anything inside another program
- other languages: only a keyword scan of `node -e`, `perl -e`, `ruby -e`, `php -r`
- copies to other machines: `scp`, `rsync`, `sftp`, `nc`, `aws s3`, `rclone`; also `rsync --delete`
- files written by `tar -x`, `unzip`, `make install`
- deletions in databases, containers or cloud accounts (`DROP TABLE`, `docker volume rm`, `terraform destroy`)

**What to expect.** Replaying about 6,000 shell commands from one person's real sessions, it stopped a little over 1%
of them. The most common reason was a Python script that deletes a path held in a variable, harmless or not: if you
run such a script often, that is the one that will get on your nerves.

**It protects against carelessness, not against a model that wants to get around it.** Same user, same uid:
a determined agent can split a command, write its own binary, or edit this file. Treat it as a seat belt, not
a sandbox. If the guard itself crashes it stays silent and lets the call through (fail-open), so a bug never
blocks your work.

## Tests

```sh
python3 -m unittest discover -s tests
```

The tests build throw-away git repositories under the system temp directory and use no network. `test_probes.py`
holds the commands a review used to try to get past the guard.

## License

MIT
