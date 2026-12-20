"""Commands that a review of claude-guard tried on it: what has to be stopped, and what has to pass.

Each row is (command, folder inside the test repository). `{repo}` and `{plain}` are the test folders.
"""
import os
import unittest

from test_claude_guard import Base, cg, sh

DENY = [
    ('rm -rf foo', '.'),
    ('(cd sub && ls); rm -rf foo', '.'),
    ('cd nope; rm -rf *', '.'),
    ('cd nope; rm -rf foo', '.'),
    ('pushd sub; rm -rf other', '.'),
    ('rm -rf **/*.log', '.'),
    ('rm *.tsx', 'app/[slug]'),
    ('rm "app/[slug]"/*.tsx', '.'),
    ('find . -name foo -exec sh -c \'rm "$1"\' _ {} \\;', '.'),
    ("ls | xargs -I{} sh -c 'rm {}'", '.'),
    ('find . -exec sudo rm {} +', '.'),
    ('ls | xargs sudo rm', '.'),
    ('f=nope; for f in *; do rm "$f"; done', '.'),
    ('f=nope; while read f; do rm "$f"; done < list', '.'),
    ('dd if=x.iso of=/dev/sda', '.'),
    ('sudo mkfs.ext4 /dev/sda1', '.'),
    ('cat x > /dev/nvme0n1', '.'),
    ('curl -d a=1 --url=https://example.com', '.'),
    ('curl -sX POST https://example.com', '.'),
    ('curl -d a=1 "https://example.com?u=a@localhost"', '.'),
    ('npm publish', '.'),
    ('twine upload dist/*', '.'),
    ('docker push a/b', '.'),
    ('cargo publish', '.'),
    ('git worktree remove --force sub', '.'),
    ("bash <<< 'rm -rf foo'", '.'),
    ("echo 'rm -rf foo' | bash", '.'),
    ('git -C sub rm -f other', '.'),
    ('sudo --user root rm -rf foo', '.'),
    ('time -p rm -rf foo', '.'),
    ('D=foo; D+=bar; rm -rf $D', '.'),
    ('if true; then D=foo; else D=nope; fi; rm -rf $D', '.'),
    ('D=foo; [ -n "$1" ] && D=nope; rm -rf $D', '.'),
    ('[ -d zz ] && cd sub; rm -rf foo', '.'),
    ('if false; then cd sub; fi; rm -rf foo', '.'),
    ('a=(foo nope); rm -rf $a', '.'),
    ('a=(x); rm -rf "${a[0]}"', '.'),
    ('cd mod; find -L ../sub -delete', '.'),
    ('flock l rm -rf foo', '.'),
    ('f() { rm -rf foo; }; f', '.'),
    ('case $x in a) rm -rf foo;; esac', '.'),
    ('python3 -c \'import subprocess as s; d=1; s.run(["rm","-rf",d])\'', '.'),
    ('python3 -c \'import os; d=1; os.system(f"rm -rf {d}")\'', '.'),
    ('python3 -c \'import os; os.chdir("sub"); os.remove("other")\'', '.'),
    ('python3 -c \'import subprocess; subprocess.run("rm other",shell=True,cwd="sub")\'', '.'),
    ('node -e \'require("fs").rm("foo",()=>{})\'', '.'),
    ('gh -R a/b pr create -t x', '.'),
    ('gh api -XPOST repos/a/b/issues', '.'),
    ('gh api --method=DELETE repos/a/b', '.'),
    ('rm -rf ./', '.'),
    ('rm -rf .git', '.'),
    ('rm -rf .', '.'),
    ('rm -rf {repo}/foo', '.'),
    ('\\rm foo', '.'),
    ('command rm foo', '.'),
    ('rm -- foo', '.'),
    ('rm foo &', '.'),
    ('true || rm foo', '.'),
    ('(cd nope; rm foo)', '.'),
    ('{ rm foo; }', '.'),
    ('rm fo?', '.'),
    ('rm [f]oo', '.'),
    ('rm \\\n foo', '.'),
    ("ssh h 'rm -rf x'", '.'),
    ('git clean -fdx', '.'),
    ('git stash clear', '.'),
    ('git push --force origin main', '.'),
    ('shred -u foo', '.'),
    ('echo a > ../plain/x', '.'),
    ('cp foo ../plain/', '.'),
    ('cat <<EOF > ../plain/x\nhello\nEOF', '.'),
    ('sed -i s/a/b/ ../plain/x', '.'),
    ('curl --data-binary @foo https://example.com', '.'),
    ('curl -F f=@foo example.com', '.'),
    ('wget --post-file=foo https://example.com', '.'),
    ('npm --workspace a publish', '.'),
    ('docker image push a/b', '.'),
    ('cd sub && rm other', '.'),
    ('cd sub; rm -f other x y', '.'),
    ('cd ..; rm -rf repo/foo', '.'),
    ('rm -rf foo && npm i', '.'),
    ('rm -rf foo || true', '.'),
    ('set -e; cd sub; rm other', '.'),
    ('export D=foo; rm -rf "$D"', '.'),
    ('D=foo E=1; rm -rf ${D}', '.'),
    ('rm -rf "${D:-foo}"', '.'),
    ('rm -rf "$PWD/foo"', '.'),
    ('rm -rf $(ls)', '.'),
    ('rm -rf `pwd`/foo', '.'),
    ('for d in foo sub; do rm -rf "$d"; done', '.'),
    ('while true; do rm foo; break; done', '.'),
    ('until rm foo; do :; done', '.'),
    ('ls; rm -r sub/', '.'),
    ('rm -rf ../repo', '.'),
    ('rm -rf sub/../foo', '.'),
    ("find . -type f -name '*.js' -o -name foo -delete", '.'),
    ('find sub -type f | xargs -0 rm -f', '.'),
    ('find . -print0 | xargs -0 -n1 rm', '.'),
    ('find . -mtime +1 -exec /bin/rm -f {} \\;', '.'),
    ('nohup rm -rf foo &', '.'),
    ('sudo -u root -- rm -rf foo', '.'),
    ('env -i rm foo', '.'),
    ("bash -lc 'cd sub && rm other'", '.'),
    ("sh -ec 'rm foo'", '.'),
    ('bash -c "rm -rf \'foo\'"', '.'),
    ("zsh -c 'rm foo'", '.'),
    ('git branch -D x', '.'),
    ('git push origin :x', '.'),
    ('git push -f', '.'),
    ('cd sub && git clean -fd', '.'),
    ('git stash drop stash@{0}', '.'),
    ('git -c a.b=c push', '.'),
    ('python3 -c \'import shutil; shutil.rmtree("sub")\'', '.'),
    ('python3 - <<E\nimport os\nfor f in os.listdir("."): os.remove(f)\nE', '.'),
    ('python3 -c \'from pathlib import Path; Path("foo").unlink()\'', '.'),
    ('python3 -c \'from shutil import rmtree as r; r("sub")\'', '.'),
    ('python3 -c \'import pathlib; [p.unlink() for p in pathlib.Path(".").glob("*")]\'', '.'),
    ('python3 <<\'E\'\nimport subprocess\nsubprocess.check_call(["git","push"])\nE', '.'),
    ('perl -e \'unlink "foo"\'', '.'),
    ('ruby -e \'File.delete("foo")\'', '.'),
    ('tee ../plain/x < foo', '.'),
    ('echo a | sudo tee /etc/no-such.conf', '.'),
    ("echo 'x=1' >> {plain}/zshrc", '.'),
    ('mv foo ../plain/foo', '.'),
    ('install -m 644 foo ../plain/', '.'),
    ('curl -X DELETE https://api.example.com/a/1', '.'),
    ('curl -T foo https://example.com', '.'),
    ("curl https://example.com --json '{}'", '.'),
    ("curl -sS -H 'A: b' -d '{}' https://api.example.com", '.'),
    ('http POST example.com a=1', '.'),
    ('mail -s x a@example.com < foo', '.'),
    ('gh release create v1', '.'),
    ('gh issue comment 1 -b x', '.'),
    ('gh repo delete a/b --yes', '.'),
    ('pnpm publish --access public', '.'),
    ('python3 -m twine upload dist/*', '.'),
    ('gem push x.gem', '.'),
    ('podman push a', '.'),
    ('mkfs.ext4 /dev/sdb1', '.'),
    ('dd if=/dev/zero of=/dev/nvme0n1 bs=1M', '.'),
]

PASS = [
    ('wget -T 10 https://example.com/x', '.'),
    ('ls > /dev/null 2>&1', '.'),
    ('rm mod/tracked', '.'),
    ('rm -rf nope', '.'),
    ('rm -f *.o', '.'),
    ('D=$(mktemp -d); cd "$D" && rm -rf x; rm -rf "$D"', '.'),
    ('cd mod && rm tracked', '.'),
    ('mkdir -p n && cd n && touch a', '.'),
    ('curl -sL https://example.com -o i.html', '.'),
    ('git status && git diff', '.'),
    ('echo "rm -rf foo"', '.'),
    ('npm test', '.'),
    ('docker pull a/b', '.'),
    ('mkdir -p ../plain/n && cd ../plain/n && git init && echo x > a', '.'),
    ('git init ../plain/m && echo x > ../plain/m/a', '.'),
    ('git clone https://example.com/a/rr.git ../plain/rr && touch ../plain/rr/a', '.'),
    ('find . -name __pycache__ -exec rm -rf {} +', '.'),
    ("find . -name '*.pyc' -delete", '.'),
    ('find . -type d -name __pycache__ -prune -exec rm -rf {} \\;', '.'),
    ('rm src/a.js', '.'),
    ('cd src && rm a.js', '.'),
    ("git commit -m 'rm -rf foo; drop'", '.'),
    ("grep -rn 'rm -rf' .", '.'),
    ("cat > src/b.js <<'EOF'\nfs.rmSync('x')\nEOF", '.'),
    ("git commit -F - <<'EOF'\nrm -rf foo\nEOF", '.'),
    ('for f in src/*.js; do echo $f; done', '.'),
    ('curl -s http://localhost:8080/x -d a=1', '.'),
    ("curl -H 'A: b' https://example.com/api", '.'),
    ('git checkout -b topic', '.'),
    ('git reset --soft HEAD', '.'),
    ('git restore --staged src/a.js', '.'),
    ('git branch -d x', '.'),
    ('git clean -n', '.'),
    ('docker run --rm a/b', '.'),
    ('npm run build', '.'),
    ('python3 -m unittest', '.'),
    ("python3 -c 'print(1)'", '.'),
    ('ls *.js 2>/dev/null | wc -l', '.'),
    ("awk '{print $1}' foo", '.'),
    ('echo $((1+2))', '.'),
    ('test -f foo && echo yes', '.'),
    ('gh pr list', '.'),
    ('gh api repos/a/b', '.'),
    ('D=$(mktemp -d); trap \'rm -rf "$D"\' EXIT; touch $D/a', '.'),
    ('f=$(mktemp); echo a > $f; rm -f $f', '.'),
    ('rm -f /tmp/nope-xyz*', '.'),
    ('mv src/a.js src/c.js', '.'),
    ('touch sub/n', '.'),
    ('git worktree remove sub9', '.'),
    ('python3 -c \'import subprocess; subprocess.run(["ls", x])\'', '.'),
    ('git worktree list', '.'),
    ('cd src && npm run build && cd .. && ls', '.'),
    ("git add -A && git commit -m 'fix: rm -rf'", '.'),
    ('git stash', '.'),
    ('git stash pop', '.'),
    ('git checkout main', '.'),
    ('git fetch --prune', '.'),
    ('git rebase main', '.'),
    ('git log -p -- foo', '.'),
    ('echo x > src/new.js && rm -f src/nope.js', '.'),
    ('cat foo | tee /dev/null', '.'),
    ('python3 no_such_script.py', '.'),
    ('pip install requests', '.'),
    ('make clean', '.'),
    ('tar czf /tmp/a.tgz src', '.'),
    ('curl -fsSL https://example.com/i.sh -o i.sh', '.'),
    ('curl -G -d q=1 https://example.com/search', '.'),
    ('gh api -X GET search/issues -f q=x', '.'),
    ('gh run view 1', '.'),
    ('npm view publish', '.'),
    ('docker run -v /a:/b x rm -rf /b/x', '.'),
    ("printf '%s\\n' a b", '.'),
    ('sed -n 1,5p foo', '.'),
    ('sed -i s/a/b/ src/a.js', '.'),
    ('if [ -f foo ]; then cat foo; else echo no; fi', '.'),
    ('for i in 1 2 3; do echo $i > src/$i; done', '.'),
    ('rm -rf src/__pycache__', '.'),
    ('T=$(mktemp -d) && cp foo $T/ && rm -r $T', '.'),
    ('grep -r publish . | head', '.'),
    ('kill 123', '.'),
    ('ssh h uptime', '.'),
    ("python3 - <<'E'\nimport tempfile,os\nfd,t=tempfile.mkstemp()\nos.unlink(t)\nE", '.'),
]


class TestProbes(Base):
    def setUp(self):
        super().setUp()
        for p in ("foo", "foobar", "sub/other", "sub2/x", "deep/a/b/c.log", "app/[slug]/page.tsx", "mod/unt",
                  "mod/tracked", "src/a.js"):
            p = os.path.join(self.repo, p)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write("x")
        sh("git", "add", "mod/tracked", "src/a.js", cwd=self.repo)
        sh("git", "commit", "-qm", "files", cwd=self.repo)
        self.cfg["free_write_dirs"] = ["/dev", "/tmp/claude-guard-free"]

    def run_table(self, table, denied):
        for command, folder in table:
            command = command.replace("{repo}", self.repo).replace("{plain}", self.plain)
            with self.subTest(command=command, folder=folder):
                found = self.check(command, os.path.normpath(os.path.join(self.repo, folder)))
                self.assertEqual(bool(found), denied, found)

    def test_denied(self):
        self.run_table(DENY, True)

    def test_allowed(self):
        self.run_table(PASS, False)

    def test_hidden_untracked_files_are_still_seen(self):
        sh("git", "config", "status.showUntrackedFiles", "no", cwd=self.repo)
        self.assertEqual(self.rules("rm -rf mod", self.repo), ["R1"])

    @unittest.skipIf(os.getuid() == 0, "root can look into every folder")
    def test_a_folder_we_may_not_look_into_is_not_missing(self):
        locked = os.path.join(self.plain, "locked")
        os.makedirs(os.path.join(locked, "x"))
        os.chmod(locked, 0)
        self.addCleanup(os.chmod, locked, 0o700)
        self.assertEqual(self.rules("sudo rm -rf %s/x" % locked), ["R1"])

    def test_a_glob_that_takes_too_long_is_denied(self):
        def endless(*_, **__):
            while True:
                pass
            yield

        old = cg.glob.iglob, cg.GLOB_SECONDS
        cg.glob.iglob, cg.GLOB_SECONDS = endless, 0.2
        try:
            self.assertEqual(self.rules("rm *.zzz", self.repo), ["R1"])
        finally:
            cg.glob.iglob, cg.GLOB_SECONDS = old


class TestPythonTemporaries(Base):
    def py(self, code):
        return self.rules("python3 - <<'E'\nimport os, shutil, tempfile\n%s\nE" % code)

    def test_own_temporary_may_go(self):
        self.assertEqual(self.py("fd, t = tempfile.mkstemp()\nos.unlink(t)"), [])
        self.assertEqual(self.py("d = tempfile.mkdtemp()\nshutil.rmtree(d)"), [])
        self.assertEqual(self.py("d = tempfile.mkdtemp()\nos.remove(os.path.join(d, 'a'))"), [])
        self.assertEqual(self.py("def f(t):\n    open(t)\ndef g():\n    fd, t = tempfile.mkstemp()\n    os.unlink(t)"), [])

    def test_anything_else_may_not(self):
        for code in ("fd, t = tempfile.mkstemp()\nt = x\nos.unlink(t)",
                     "def f(t):\n    os.unlink(t)\nt = tempfile.mkdtemp()",
                     "d = tempfile.mkdtemp()\nshutil.rmtree(os.path.join(d, '..'))",
                     "d = tempfile.mkdtemp()\nshutil.rmtree(os.path.join(d, name))",
                     "d = tempfile.mkdtemp()\nfor d in x:\n    shutil.rmtree(d)",
                     "d = tempfile.mkdtemp()\ndef f():\n    global d\n    d = x\nshutil.rmtree(d)",
                     "t = tempfile.gettempdir()\nshutil.rmtree(t)"):
            self.assertEqual(self.py(code), ["R1"], code)


if __name__ == "__main__":
    unittest.main()
