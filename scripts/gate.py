#!/usr/bin/env python3
# The project's gate (.public-builder/config.json "gate": a list of argv lists, usually compile and lint), run on the
# runner before the recipe when the dispatch asked for it (input gate=true; MicroCI's ci_run). run.sh calls this with a
# throwaway copy of the checkout, so nothing the gate installs or writes reaches the recipe's tree. A fresh runner has
# no packages, so they are installed first: a package-manager step's folder before it, and from the second step on every
# package folder of the repository, as the owner's checkout has them (a plain `node script` loads them too). The first
# step goes before that, since in many repositories it fetches shared files. Exit 0: every step passed (or no gate).
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import tarfile
import urllib.request
import zipfile

BUN = "1.4.3"
# Each step's own limit (config "gate_step_timeout_seconds", 30 to 1700): a hung step fails fast and is named, instead of
# eating the whole gate's 1800 s (a macOS type check sat 30 min three times, MailBuddy 2026-12-10).
STEP_LIMIT = 600
ROOT = os.path.abspath(sys.argv[1])
WINDOWS = os.name == "nt"
installed = set()


def say(text):
    print(text, flush=True)


def program(name):
    # Git's bash and sh on Windows, never PATH's: System32's bash.exe is WSL's launcher.
    low = name.lower()
    if WINDOWS and low in ("bash", "bash.exe", "sh", "sh.exe") and os.environ.get("PB_BASH"):
        git_bash = os.environ["PB_BASH"]
        return git_bash if low.startswith("bash") else os.path.join(os.path.dirname(git_bash), "sh.exe")
    found = shutil.which(name)
    if not found and name in ("python", "python3"):
        return sys.executable
    return found or name


def stop_tree(proc):
    if WINDOWS:
        subprocess.call(["taskkill", "/T", "/F", "/PID", str(proc.pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
    proc.wait()


# Runs one command with stdin closed; past `limit` seconds its whole process tree is ended and it answers 124.
def run(argv, cwd=ROOT, limit=None):
    sys.stdout.flush()
    limit = limit or STEP_LIMIT
    try:
        proc = subprocess.Popen([program(argv[0])] + argv[1:], cwd=cwd, stdin=subprocess.DEVNULL, start_new_session=not WINDOWS)
    except OSError as e:
        say("!! %s: %s" % (argv[0], e))
        return 127
    try:
        return proc.wait(timeout=limit)
    except subprocess.TimeoutExpired:
        stop_tree(proc)
        say("== gate step TIMED OUT after %ds (gate_step_timeout_seconds): %s" % (limit, " ".join(argv)))
        return 124


def must(argv, cwd=ROOT):
    say("== gate setup (%s): %s" % (os.path.relpath(cwd, ROOT), " ".join(argv)))
    code = run(argv, cwd)
    if code:
        say("== gate FAILED (exit %d): setup: %s" % (code, " ".join(argv)))
        sys.exit(1)


def exists(*parts):
    return os.path.exists(os.path.join(*parts))


def ensure_bun():
    if not shutil.which("bun"):
        must(["npm", "install", "-g", "bun@" + BUN, "--no-audit", "--no-fund"])


# A runner without Go (the macOS ones) gets the version go.mod names, from go.dev.
def ensure_go():
    if shutil.which("go") or not exists(ROOT, "go.mod"):
        return
    with open(os.path.join(ROOT, "go.mod"), encoding="utf-8") as f:
        version = next((line.split()[1] for line in f if line.startswith("go ")), "")
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}[platform.machine().lower()]
    system = "windows" if WINDOWS else platform.system().lower()
    ext = "zip" if WINDOWS else "tar.gz"
    url = "https://go.dev/dl/go%s.%s-%s.%s" % (version, system, arch, ext)
    say("== gate setup: " + url)
    dest = os.path.join(os.path.dirname(ROOT), "gate-go")
    archive = dest + "." + ext
    urllib.request.urlretrieve(url, archive)
    if WINDOWS:
        with zipfile.ZipFile(archive) as z:
            z.extractall(dest)
    else:
        os.makedirs(dest, exist_ok=True)
        subprocess.check_call(["tar", "-xzf", archive, "-C", dest])
    os.environ["PATH"] = os.path.join(dest, "go", "bin") + os.pathsep + os.environ["PATH"]


# The submodules at or under folder (.gitmodules), root relative.
def submodules(folder):
    if not exists(ROOT, ".gitmodules"):
        return []
    out = subprocess.run(["git", "config", "-f", ".gitmodules", "--get-regexp", r"\.path$"], cwd=ROOT,
                         capture_output=True, text=True).stdout
    rel = os.path.relpath(folder, ROOT).replace(os.sep, "/")
    paths = [line.split(None, 1)[1].strip() for line in out.splitlines() if " " in line]
    return [p for p in paths if rel == "." or p == rel or p.startswith(rel + "/")]


# The folder's packages, by its lockfile; a folder with no package.json of its own needs none. A failing install fails the
# gate when a step names the folder (needed), and is only said when it was installed along with the rest.
def install(folder, needed=True):
    folder = os.path.abspath(folder)
    if folder in installed or not exists(folder, "package.json"):
        return
    installed.add(folder)
    for sub in submodules(folder):
        must(["git", "submodule", "update", "--init", "--recursive", sub])
        install(os.path.join(ROOT, sub), needed)
    if exists(folder, "bun.lock") or exists(folder, "bun.lockb"):
        ensure_bun()
        argv = ["bun", "install"]
    elif exists(folder, "package-lock.json"):
        argv = ["npm", "ci", "--no-audit", "--no-fund"]
    else:
        argv = ["npm", "install", "--no-audit", "--no-fund"]
    if needed:
        must(argv, folder)
        return
    say("== gate setup (%s): %s" % (os.path.relpath(folder, ROOT), " ".join(argv)))
    code = run(argv, folder)
    if code:
        say("!! gate setup: exit %d, carrying on" % code)


# The root's and each top folder's packages, where there is a lockfile.
def install_all():
    for name in ["."] + sorted(os.listdir(ROOT)):
        folder = os.path.join(ROOT, name)
        if name != "node_modules" and any(exists(folder, lock) for lock in ("package-lock.json", "bun.lock", "bun.lockb")):
            install(folder, False)


# What a step needs before it runs: a package manager's step gets its folder's packages (--prefix, --cwd or the root).
def prepare(step):
    tool = os.path.splitext(os.path.basename(step[0]))[0].lower()
    if tool == "go":
        ensure_go()
        return
    if tool not in ("npm", "npx", "bun", "bunx", "yarn", "pnpm"):
        return
    folder = "."
    for i, arg in enumerate(step[1:], 1):
        if arg in ("--prefix", "--cwd", "-C") and i + 1 < len(step):
            folder = step[i + 1]
        elif arg.startswith(("--prefix=", "--cwd=")):
            folder = arg.split("=", 1)[1]
    # a script may call bun itself (npm run typecheck -> bun check)
    ensure_bun()
    install(os.path.join(ROOT, folder))


def main():
    global STEP_LIMIT
    try:
        with open(os.path.join(ROOT, ".public-builder", "config.json"), encoding="utf-8-sig") as f:
            config = json.load(f)
        gate = config.get("gate") or []
        steps = [[str(a) for a in step] for step in gate if step]
        limit = config.get("gate_step_timeout_seconds")
        if isinstance(limit, int) and not isinstance(limit, bool) and 30 <= limit <= 1700:
            STEP_LIMIT = limit
    except (OSError, ValueError, TypeError, AttributeError) as e:
        say("== gate FAILED (exit 1): .public-builder/config.json could not be read: %s" % e)
        return 1
    if not steps:
        say("== gate: none in .public-builder/config.json")
        return 0
    # Node's default heap on a macOS runner (7 GB) is about 2 GB, too little for a large app's type check.
    if "max-old-space-size" not in os.environ.get("NODE_OPTIONS", ""):
        os.environ["NODE_OPTIONS"] = (os.environ.get("NODE_OPTIONS", "") + " --max-old-space-size=4096").strip()
    # Every submodule first, whatever the steps are: an app's tsconfig or lint config often extends a file inside one
    # (house-app/materialbase), and a first step the gate does not see as a package step (bash -c ..., before the
    # second step's install of every folder) would otherwise run without it. A failure is said and the steps still run:
    # one that needs the folder then fails on its own, by name.
    if exists(ROOT, ".gitmodules"):
        say("== gate setup: git submodule update --init --recursive")
        code = run(["git", "submodule", "update", "--init", "--recursive"])
        if code:
            say("!! gate setup: submodules exit %d, carrying on" % code)
    for i, step in enumerate(steps):
        prepare(step)
        if i == 1:
            install_all()
        line = " ".join(step)
        say("== gate: " + line)
        code = run(step)
        if code:
            say("== gate FAILED (exit %d): %s" % (code, line))
            return 1
    say("== gate passed (%d step(s))" % len(steps))
    return 0


if __name__ == "__main__":
    sys.exit(main())
