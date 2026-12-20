"""Tests for claude-guard. Standard library only: python3 -m unittest discover -s tests"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import claude_guard as cg  # noqa: E402

HOOK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "claude_guard.py")
GIT_ENV = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")


def sh(*cmd, cwd=None):
    subprocess.run(cmd, cwd=cwd, check=True, capture_output=True, env=GIT_ENV)


class Base(unittest.TestCase):
    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp(prefix="cg-test-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.state = os.path.join(self.root, "state")
        self.cfg = cg.default_config()
        # nothing is "free" here: the test folders live in /tmp, which is free by default
        self.cfg.update(free_write_dirs=["/dev"], free_delete_dirs=[], state_dir=self.state)
        # a git repository with one tracked file, and a plain folder outside any repository
        self.repo = os.path.join(self.root, "repo")
        os.makedirs(self.repo)
        sh("git", "init", "-q", cwd=self.repo)
        with open(os.path.join(self.repo, "tracked.txt"), "w") as f:
            f.write("x\n")
        sh("git", "add", "tracked.txt", cwd=self.repo)
        sh("git", "commit", "-qm", "init", cwd=self.repo)
        self.plain = os.path.join(self.root, "plain")
        os.makedirs(self.plain)
        open(os.path.join(self.plain, "file.txt"), "w").close()

    def check(self, command, cwd=None):
        return [(v.rule, v.what) for v in cg.analyze("Bash", {"command": command}, cwd or self.root, self.cfg)]

    def rules(self, command, cwd=None):
        return sorted({r for r, _ in self.check(command, cwd)})


class TestR1(Base):
    def test_rm_outside_git_is_denied(self):
        self.assertEqual(self.rules("rm -rf %s" % self.plain), ["R1"])
        self.assertEqual(self.rules("rm %s/file.txt" % self.plain), ["R1"])

    def test_rm_of_clean_tracked_file_is_allowed(self):
        self.assertEqual(self.rules("rm %s/tracked.txt" % self.repo), [])

    def test_rm_of_changed_or_untracked_is_denied(self):
        with open(os.path.join(self.repo, "tracked.txt"), "a") as f:
            f.write("changed\n")
        self.assertEqual(self.rules("rm tracked.txt", self.repo), ["R1"])
        with open(os.path.join(self.repo, "new.txt"), "w") as f:
            f.write("untracked")
        self.assertEqual(self.rules("rm new.txt", self.repo), ["R1"])

    def test_missing_path_is_allowed(self):
        self.assertEqual(self.rules("rm -rf %s/nope" % self.root), [])

    def test_relative_path_follows_cd(self):
        self.assertEqual(self.rules("cd %s && rm file.txt" % self.plain), ["R1"])

    def test_unknown_variable_is_denied_and_known_one_is_resolved(self):
        self.assertEqual(self.rules('rm -rf "$SOMETHING/x"'), ["R1"])
        self.assertEqual(self.rules("D=%s; rm -rf $D/nope" % self.root), [])
        self.assertEqual(self.rules("D=%s; rm -rf $D/plain" % self.root), ["R1"])

    def test_mktemp_directory_made_by_the_same_command_is_free(self):
        self.assertEqual(self.rules('d=$(mktemp -d) && touch "$d/a" && rm -rf "$d"'), [])

    def test_wrappers_and_shells_are_looked_through(self):
        for cmd in ("sudo rm -rf %s", "nice -n 5 rm -rf %s", "env A=1 rm -rf %s", "timeout 5 rm -rf %s",
                    "bash -c 'rm -rf %s'", "sh -c \"rm -rf %s\"", "eval rm -rf %s", "echo $(rm -rf %s)",
                    "true && (rm -rf %s)", "if true; then rm -rf %s; fi"):
            self.assertEqual(self.rules(cmd % self.plain), ["R1"], cmd)

    def test_heredoc_into_a_shell_is_looked_through(self):
        self.assertEqual(self.rules("bash <<EOF\nrm -rf %s\nEOF" % self.plain), ["R1"])

    def test_find_delete_and_xargs(self):
        self.assertEqual(self.rules("find %s -name '*.txt' -delete" % self.plain), ["R1"])
        self.assertEqual(self.rules("find %s -exec rm {} +" % self.plain), ["R1"])
        self.assertEqual(self.rules("ls | xargs rm"), ["R1"])

    def test_glob_and_braces_are_expanded(self):
        self.assertEqual(self.rules("rm %s/*.txt" % self.plain), ["R1"])
        self.assertEqual(self.rules("rm %s/{file,other}.txt" % self.plain), ["R1"])

    def test_quoted_glob_is_not_expanded(self):
        self.assertEqual(self.rules("rm '%s/*.txt'" % self.plain), [])

    def test_free_delete_dir_only_for_own_files(self):
        self.cfg["free_delete_dirs"] = [self.root]
        self.assertEqual(self.rules("rm -rf %s" % self.plain), [])
        self.assertEqual(self.rules("rm -rf %s" % self.root), ["R1"])

    def test_pycache_is_junk(self):
        d = os.path.join(self.plain, "__pycache__")
        os.makedirs(d)
        self.assertEqual(self.rules("rm -rf %s" % d), [])

    def test_remote_deletion_cannot_be_checked(self):
        self.assertEqual(self.rules("ssh host 'rm -rf /srv/data'"), ["R1"])

    def test_quoted_text_is_not_a_command(self):
        self.assertEqual(self.rules("echo 'rm -rf %s'" % self.plain), [])
        self.assertEqual(self.rules("grep 'rm -rf' notes.txt # rm -rf %s" % self.plain), [])


class TestGit(Base):
    def test_clean_and_reset(self):
        self.assertEqual(self.rules("git clean -fd", self.repo), ["R1"])
        self.assertEqual(self.rules("git clean -n", self.repo), [])
        self.assertEqual(self.rules("git reset --hard", self.repo), [])          # clean tree: nothing to lose
        with open(os.path.join(self.repo, "tracked.txt"), "a") as f:
            f.write("work in progress\n")
        self.assertEqual(self.rules("git reset --hard", self.repo), ["R1"])
        self.assertEqual(self.rules("git checkout -- tracked.txt", self.repo), ["R1"])
        self.assertEqual(self.rules("git restore tracked.txt", self.repo), ["R1"])
        self.assertEqual(self.rules("git restore --staged tracked.txt", self.repo), [])
        self.assertEqual(self.rules("git -C %s checkout ." % self.repo, self.root), ["R1"])

    def test_branch_stash_force_push(self):
        self.assertEqual(self.rules("git branch -D feature", self.repo), ["R1"])
        self.assertEqual(self.rules("git stash drop", self.repo), ["R1"])
        self.assertEqual(self.rules("git push --force origin main", self.repo), ["R1", "R4"])

    def test_push_is_a_third_party_unless_switched_off(self):
        self.assertEqual(self.rules("git push origin main", self.repo), ["R4"])
        self.assertEqual(self.rules("git push --dry-run", self.repo), [])
        self.cfg["guard_git_push"] = False
        self.assertEqual(self.rules("git push origin main", self.repo), [])

    def test_ordinary_git_is_free(self):
        for cmd in ("git status", "git add -A", "git commit -qm x", "git log --oneline", "git diff"):
            self.assertEqual(self.rules(cmd, self.repo), [], cmd)


class TestR2(Base):
    def test_redirect_into_a_plain_folder(self):
        self.assertEqual(self.rules("echo hi > %s/out.txt" % self.plain), ["R2"])
        self.assertEqual(self.rules("echo hi >> %s/out.txt" % self.plain), ["R2"])
        self.assertEqual(self.rules("echo hi | tee %s/out.txt" % self.plain), ["R2"])
        self.assertEqual(self.rules("cat <<EOF > %s/out.txt\nhi\nEOF" % self.plain), ["R2"])

    def test_inside_a_repo_is_free(self):
        self.assertEqual(self.rules("echo hi > %s/out.txt" % self.repo), [])
        self.assertEqual(self.rules("cp %s/tracked.txt %s/copy.txt" % (self.repo, self.repo)), [])

    def test_harmless_redirects(self):
        self.assertEqual(self.rules("ls > /dev/null 2>&1"), [])
        self.assertEqual(self.rules("make 2>&1 | head"), [])
        self.assertEqual(self.rules("echo '>' x"), [])

    def test_free_write_dirs(self):
        self.cfg["free_write_dirs"] = [self.plain]
        self.assertEqual(self.rules("echo hi > %s/out.txt" % self.plain), [])

    def test_copy_move_touch_sed_dd_curl(self):
        for cmd in ("cp %s/tracked.txt %s/c.txt" % (self.repo, self.plain), "mv x %s/y" % self.plain,
                    "cp -t %s x" % self.plain, "touch %s/new" % self.plain,
                    "sed -i s/a/b/ %s/file.txt" % self.plain, "dd if=x of=%s/out" % self.plain,
                    "curl -o %s/page.html https://localhost/" % self.plain):
            self.assertEqual(self.rules(cmd), ["R2"], cmd)

    def test_sed_without_i_only_reads(self):
        self.assertEqual(self.rules("sed s/a/b/ %s/file.txt" % self.plain), [])

    def test_mkdir_then_git_init_is_not_blocked(self):
        self.assertEqual(self.rules("mkdir -p %s/new && cd %s/new && git init" % (self.plain, self.plain)), [])

    def test_edit_tools(self):
        for tool in ("Write", "Edit", "MultiEdit"):
            found = cg.analyze(tool, {"file_path": os.path.join(self.plain, "a.txt")}, self.root, self.cfg)
            self.assertEqual([v.rule for v in found], ["R2"])
            self.assertEqual(found[0].bind, self.plain)
        self.assertEqual(cg.analyze("Write", {"file_path": os.path.join(self.repo, "a.txt")}, self.root, self.cfg), [])
        found = cg.analyze("NotebookEdit", {"notebook_path": os.path.join(self.plain, "n.ipynb")}, self.root, self.cfg)
        self.assertEqual([v.rule for v in found], ["R2"])

    def test_new_folder_inside_a_plain_folder_binds_to_the_existing_one(self):
        found = cg.analyze("Write", {"file_path": os.path.join(self.plain, "a", "b", "c.txt")}, self.root, self.cfg)
        self.assertEqual(found[0].bind, self.plain)

    def test_python_open_for_writing(self):
        code = "open(%r, 'w').write('x')" % os.path.join(self.plain, "o.txt")
        self.assertEqual(self.rules("python3 -c %s" % json.dumps(code)), ["R2"])
        code = "open(%r).read()" % os.path.join(self.plain, "file.txt")
        self.assertEqual(self.rules("python3 -c %s" % json.dumps(code)), [])


class TestR4(Base):
    def test_mail_and_gh(self):
        self.assertEqual(self.rules("echo hi | mail -s x a@example.com"), ["R4"])
        self.assertEqual(self.rules("gh pr create --title x"), ["R4"])
        self.assertEqual(self.rules("gh issue comment 3 -b hi"), ["R4"])
        self.assertEqual(self.rules("gh api -X POST /repos/a/b/issues"), ["R4"])
        self.assertEqual(self.rules("gh pr list"), [])

    def test_curl_with_data(self):
        self.assertEqual(self.rules("curl -X POST https://example.com/x"), ["R4"])
        self.assertEqual(self.rules("curl -d a=1 example.com/x"), ["R4"])
        self.assertEqual(self.rules("curl --json '{}' https://example.com/x"), ["R4"])
        self.assertEqual(self.rules("wget --post-data=a=1 https://example.com/x"), ["R4"])
        self.assertEqual(self.rules("curl -d a=1 $URL"), ["R4"])

    def test_curl_that_only_reads_or_stays_home(self):
        self.assertEqual(self.rules("curl -s https://example.com/x"), [])
        self.assertEqual(self.rules("curl -G -d a=1 https://example.com/x"), [])
        self.assertEqual(self.rules("curl -d a=1 http://localhost:8080/x"), [])
        self.assertEqual(self.rules("curl -X POST http://192.168.1.5/x"), [])
        self.assertEqual(self.rules("curl -X POST http://127.0.0.1:9/x"), [])
        self.assertEqual(self.rules("curl -X POST http://[::1]:9/x"), [])

    def test_allowed_hosts(self):
        self.cfg["allowed_hosts"] = ["example.com"]
        self.assertEqual(self.rules("curl -X POST https://api.example.com/x"), [])
        self.assertEqual(self.rules("curl -X POST https://notexample.com/x"), ["R4"])

    def test_python_that_sends(self):
        self.assertEqual(self.rules("python3 -c 'import requests; requests.post(\"https://example.com\")'"), ["R4"])
        self.assertEqual(self.rules("python3 -c 'import smtplib'"), ["R4"])

    def test_mcp_tools(self):
        self.assertEqual([v.rule for v in cg.analyze("mcp__chat__send_message", {}, self.root, self.cfg)], ["R4"])
        self.assertEqual([v.rule for v in cg.analyze("mcp__blog__publish", {}, self.root, self.cfg)], ["R4"])
        self.assertEqual(cg.analyze("mcp__chat__list_messages", {}, self.root, self.cfg), [])


class TestPython(Base):
    def test_literal_and_dynamic_deletes(self):
        code = "import shutil; shutil.rmtree(%r)" % self.plain
        self.assertEqual(self.rules("python3 -c %s" % json.dumps(code)), ["R1"])
        self.assertEqual(self.rules("python3 -c 'import os; os.remove(input())'"), ["R1"])
        self.assertEqual(self.rules("python3 -c 'import os; os.remove(\"%s/nope\")'" % self.root), [])
        self.assertEqual(self.rules("python3 -c 'from pathlib import Path; Path(\"%s/file.txt\").unlink()'" % self.plain), ["R1"])

    def test_text_that_mentions_a_deletion_is_not_a_deletion(self):
        self.assertEqual(self.rules("python3 -c 'print(\"shutil.rmtree(x)\")'"), [])

    def test_heredoc_and_script_file(self):
        body = "import os\nos.unlink(%r)\n" % os.path.join(self.plain, "file.txt")
        self.assertEqual(self.rules("python3 - <<'EOF'\n%sEOF" % body), ["R1"])
        script = os.path.join(self.root, "s.py")
        with open(script, "w") as f:
            f.write(body)
        self.assertEqual(self.rules("python3 %s" % script), ["R1"])

    def test_subprocess_with_a_literal_command(self):
        code = "import subprocess; subprocess.run(['rm', '-rf', %r])" % self.plain
        self.assertEqual(self.rules("python3 -c %s" % json.dumps(code)), ["R1"])

    def test_other_interpreters_are_flagged_when_they_say_delete(self):
        self.assertEqual(self.rules("node -e 'require(\"fs\").unlinkSync(process.argv[1])'"), ["R1"])
        self.assertEqual(self.rules("node -e 'console.log(1)'"), [])


def transcript(path, *entries):
    with open(path, "w") as f:
        for e in entries:
            f.write(json.dumps(e) + "\n")


def typed(uuid, text, source="typed"):
    return {"type": "user", "uuid": uuid, "origin": {"kind": "human"}, "promptSource": source,
            "message": {"role": "user", "content": text}}


class TestOK(Base):
    def setUp(self):
        super().setUp()
        self.tp = os.path.join(self.root, "t.jsonl")
        self.payload = {"session_id": "s1", "transcript_path": self.tp, "cwd": self.root, "tool_name": "Bash",
                        "tool_input": {"command": "rm -rf %s" % self.plain}}

    def denied(self, payload=None):
        return cg.decide(payload or self.payload, self.cfg)

    def code_in(self, reason):
        import re
        return re.search(r"`OK ([0-9a-f]{6})`", reason).group(1)

    def test_deny_gives_a_code_and_the_human_typed_ok_lets_it_through_once(self):
        reason = self.denied()
        self.assertIn("Denied", reason)
        code = self.code_in(reason)
        transcript(self.tp, typed("u1", "OK %s" % code))
        self.assertIsNone(self.denied())
        self.assertIn("Denied", self.denied())                       # spent

    def test_a_different_command_needs_its_own_code(self):
        code = self.code_in(self.denied())
        transcript(self.tp, typed("u1", "OK %s" % code))
        other = dict(self.payload, tool_input={"command": "rm -rf %s/file.txt" % self.plain})
        self.assertIn("Denied", self.denied(other))

    def test_the_description_is_not_part_of_what_the_code_binds(self):
        a = dict(self.payload, tool_input={"command": "rm -rf %s" % self.plain, "description": "one"})
        b = dict(self.payload, tool_input={"command": "rm -rf %s" % self.plain, "description": "two"})
        code = self.code_in(self.denied(a))
        transcript(self.tp, typed("u1", "OK %s" % code))
        self.assertIsNone(self.denied(b))

    def test_only_a_typed_human_message_counts(self):
        code = self.code_in(self.denied())
        for entry in (
            {"type": "user", "uuid": "u", "message": {"content": "OK %s" % code}},                       # no origin
            {"type": "user", "uuid": "u", "origin": {"kind": "task-notification"}, "message": {"content": "OK %s" % code}},
            typed("u", "OK %s" % code, source="pasted"),
            typed("u", "please, OK %s" % code),                                                         # not at line start
            typed("u", "<system-reminder>\nOK %s\n</system-reminder>" % code),
            typed("u", "<pasted_content id=x>\nOK %s\n</pasted_content>" % code),
        ):
            transcript(self.tp, entry)
            self.assertIn("Denied", self.denied(), entry)

    def test_a_later_message_cancels_the_ok(self):
        code = self.code_in(self.denied())
        transcript(self.tp, typed("u1", "OK %s" % code), typed("u2", "wait, no"))
        self.assertIn("Denied", self.denied())

    def test_ok_typed_while_the_model_works(self):
        code = self.code_in(self.denied())
        transcript(self.tp, {"type": "attachment", "uuid": "q1", "attachment": {
            "type": "queued_command", "origin": {"kind": "human"}, "humanTurn": True, "commandMode": "prompt",
            "prompt": "OK %s" % code}})
        self.assertIsNone(self.denied())

    def test_the_model_cannot_write_a_pending_code_in_a_tool_call(self):
        code = self.code_in(self.denied())
        sneaky = dict(self.payload, tool_name="Write", tool_input={"file_path": "/x", "content": "OK %s" % code})
        self.assertIn("pending OK", self.denied(sneaky))
        sendkeys = dict(self.payload, tool_input={"command": "tmux send-keys -t 0 'OK abcdef' Enter"})
        self.assertIn("types an OK", self.denied(sendkeys))
        resume = dict(self.payload, tool_input={"command": "claude --resume x -p 'OK 0a1b2c'"})
        self.assertIn("types an OK", self.denied(resume))

    def test_r2_alone_is_per_folder_and_lasts_the_session(self):
        p = dict(self.payload, tool_name="Write", tool_input={"file_path": os.path.join(self.plain, "a.txt")})
        code = self.code_in(self.denied(p))
        transcript(self.tp, typed("u1", "OK %s" % code))
        self.assertIsNone(self.denied(p))
        transcript(self.tp, typed("u2", "thanks"))
        other_file = dict(p, tool_input={"file_path": os.path.join(self.plain, "b.txt")})
        self.assertIsNone(self.denied(other_file))                           # same folder, still fine
        other_folder = dict(p, tool_input={"file_path": os.path.join(self.root, "b.txt")})
        self.assertIn("Denied", self.denied(other_folder))
        other_session = dict(p, session_id="s2")
        self.assertIn("Denied", self.denied(other_session))

    def test_mixed_rules_get_one_code_for_the_exact_command(self):
        p = dict(self.payload, tool_input={"command": "rm -rf %s && echo x > %s/o" % (self.plain, self.plain)})
        reason = self.denied(p)
        self.assertIn("R1+R2", reason)
        self.assertEqual(reason.count("`OK "), 1)

    def test_allowed_calls_say_nothing(self):
        p = dict(self.payload, tool_input={"command": "ls -la"})
        self.assertIsNone(self.denied(p))


class TestHook(Base):
    def run_hook(self, payload, env=None):
        conf = os.path.join(self.root, "hook-config.json")
        with open(conf, "w") as f:
            json.dump({"free_write_dirs": ["/dev"], "free_delete_dirs": []}, f)
        e = dict(os.environ, CLAUDE_GUARD_STATE=self.state, CLAUDE_GUARD_CONFIG=conf)
        e.update(env or {})
        return subprocess.run([sys.executable, "-I", HOOK], input=json.dumps(payload), capture_output=True,
                              text=True, env=e)

    def test_deny_json_and_silence(self):
        denied = self.run_hook({"session_id": "s", "cwd": self.root, "tool_name": "Bash",
                                "tool_input": {"command": "rm -rf %s" % self.plain}})
        self.assertEqual(denied.returncode, 0)
        out = json.loads(denied.stdout)["hookSpecificOutput"]
        self.assertEqual((out["hookEventName"], out["permissionDecision"]), ("PreToolUse", "deny"))
        quiet = self.run_hook({"session_id": "s", "cwd": self.root, "tool_name": "Bash",
                               "tool_input": {"command": "ls"}})
        self.assertEqual((quiet.returncode, quiet.stdout), (0, ""))

    def test_off_switch_and_garbage_input(self):
        call = {"session_id": "s", "cwd": self.root, "tool_name": "Bash",
                "tool_input": {"command": "rm -rf %s" % self.plain}}
        self.assertEqual(self.run_hook(call, {"CLAUDE_GUARD": "0"}).stdout, "")
        r = subprocess.run([sys.executable, "-I", HOOK], input="not json", capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout), (0, ""))

    def test_config_file(self):
        conf = os.path.join(self.root, "conf.json")
        with open(conf, "w") as f:
            json.dump({"free_delete_dirs": [self.root], "allowed_hosts": ["example.com"]}, f)
        cfg = cg.load_config(conf)
        self.assertEqual(cfg["free_delete_dirs"], [self.root])
        self.assertEqual(cfg["allowed_hosts"], ["example.com"])
        self.assertTrue(cfg["guard_git_push"])
        self.assertEqual(cg.load_config(os.path.join(self.root, "missing.json"))["allowed_hosts"], [])

    def test_cli_helpers(self):
        r = subprocess.run([sys.executable, "-I", HOOK, "--check", "git push", "--cwd", self.repo],
                           capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout.startswith("R4:")), (1, True))
        r = subprocess.run([sys.executable, "-I", HOOK, "--print-settings"], capture_output=True, text=True)
        self.assertIn("PreToolUse", json.loads(r.stdout)["hooks"])


if __name__ == "__main__":
    unittest.main()
