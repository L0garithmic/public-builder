# public-builder

Builds the owners' private projects on GitHub's hosted runners (macOS, Linux, Windows, x64 and ARM). Source never
lives here and no build output reaches these logs: each run prints one line (`PASS|FAIL exit=N log=stored t=Ns`), the
full log and any outputs are sealed to the owners' key and stored privately, and `scrub-logs` then deletes the run's
log. A log that could not be stored, after 5 tries over about 2 minutes, reads `log=NOT-stored ship=<stage>[:<code>]`, the
code being only AWS's error code or a fixed word (`ship=put:SlowDown`, `ship=put:network`). Runs are dispatched by allowed owners only (`vars.PB_ALLOWED_ACTORS`); there are no PR triggers, artifacts or
caches. The log store is reached through GitHub OIDC with a role that can only write; there is no stored key for it.
The private sources are read through the owners' read-only GitHub App (`vars.PB_APP_ID`, `secrets.PB_APP_KEY`): the
project's `PB_<ALIAS>_SOURCES` lists its repositories (`owner/repo` a line, the one to build first) and each run mints a
one-hour `contents: read` token for exactly those, revoked when the recipe ends.
Each project's secrets live in a GitHub environment named for its alias (limited to `main`): `PB_<ALIAS>_SOURCES`, the
two compile-cache keys and the optional bundle. The repository secrets are the shared settings only.
The compile cache is on Backblaze B2 (S3-compatible; downloads cost about a ninth of S3's): each project has two B2
keys (`PB_<ALIAS>_B2` for `cache/<ALIAS>/`, `PB_<ALIAS>_B2T` for `trusted/<ALIAS>/`), each limited to its own prefix;
a release or secrets run gets only the trusted one. Entries expire 14 days after they are written. A project with no
B2 key uses the S3 cache.
A dispatch with `release` on hands the project's recipe `PB_RELEASE=1`: it builds what ships, at its shipping profile,
instead of its faster CI build. A dispatch with a `mode` (a-z, 0-9, `-`) hands the recipe `PB_MODE=<mode>`: a
project's own extra job, such as a long test, chosen by the recipe; the run's title ends in the mode. Without one the
recipe runs its default build, exactly as before.
A dispatch with `inputs` (empty, or `key=value;key=value`: keys sorted, each `^[a-z][a-z0-9_]{0,23}$`, each value
`^[A-Za-z0-9._,:/-]{1,128}$`, at most 10 pairs, 900 characters in all) hands the recipe `PB_INPUTS=<the string>` and one
`PB_IN_<KEY>=<value>` per pair (which plane, which screens, which locales). `run.sh` re-checks the rules and fails a bad value
with exit 5 without printing it; the pairs are in the private log's header. They are part of the concurrency group, so runs
that differ only in `inputs` do not replace each other, and not in the run title.

A submodule whose `.gitmodules` entry has `branch = <name>` follows that branch's tip on every run, not the commit the
repository records: right after the checkout it is updated with `--remote` and staged in the run's own checkout, so the
gate and any `git submodule update` in the recipe keep the tip. The private log says `== submodule <path> follows <branch>
at <commit>`. Every Buddy app's `house-app/materialbase` does this (MaterialBase main; the owner, 2026-12-10).

Opt-in options (a run that asks for none behaves exactly as above):
* `gate` on (MicroCI's `ci_run` always sends it): before the recipe, `scripts/gate.py` runs the private repository's
  `.public-builder/config.json` `gate` commands in a throwaway copy of the checkout, installing every package folder from the second step on, and a
  package-manager step's folder (its submodules too, by its lockfile), and Bun or Go when the runner lacks it; 1800 s at
  most, and each command 600 s at most (config `gate_step_timeout_seconds`, 30 to 1700): a hung step ends with
  `== gate step TIMED OUT after Ns` and exit 124. A failure skips the recipe, the line says `phase=gate` and the sealed log says `== gate FAILED (exit N): <command>`.
* `secrets` on: the project's secret `PB_<ALIAS>_SECRETS` (base64 of a `.tar.gz` of one folder, at most 48 KB; set it
  with MicroCI's `ci_secrets`) is unpacked into a mode-700 folder and the recipe gets `PB_SECRETS=<folder>`, plus each
  `KEY=VALUE` line of the folder's optional `env` file as an environment variable (KEY is `[A-Z][A-Z0-9_]{0,63}` and
  does not start with `PB_`, `GITHUB_`, `RUNNER_`, `ACTIONS_` or `AWS_`; a bad line fails the run naming its number).
  Typical contents: an Apple distribution `.p12` and its password, App Store profiles, a test account's password. The
  bundle itself never reaches the recipe, no value is written to the public log, and the folder, the keychain and the
  profiles are removed after the recipe (and after any debug session). The run's title ends in `secrets`.
* `PB_LIB`: every recipe gets the folder of `scripts/lib`; `. "$PB_LIB/pb.sh"` opts in to `pb_cache_restore <name> <key>
  <dir>` / `pb_cache_save <name> <key> <dir>` (a zstd or gzip tarball in the project's private S3 cache prefix; a miss
  returns 1, an unavailable cache never fails the build; release and secrets runs use their own `-trusted` prefix, and a
  save of the secrets or keychain folders, or one that holds them or the work folder, is refused) and, on a macOS secrets run, `pb_apple_signing` (a keychain
  with the one `*.p12` of `PB_SECRETS`, whose password is `P12_PASSWORD` (a line of the bundle's `env` file) or `<name>.pw` beside it; every
  `*.mobileprovision` installed; exports `PB_KEYCHAIN` and `PB_KEYCHAIN_PASSWORD`).
  `pb_cache_save` then prunes that name's copies in the run's own prefix: all but the newest 2 are deleted, and the
  second-newest too when over 7 days old (each name has its own `<name>/` sub-prefix, so names never share a pool); a key that cannot delete
  says so once and the build goes on. On any OS's secrets run, `pb_android_signing` opens the bundle's one `*.jks` or `*.keystore`
  (env file lines `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`), checks the alias, and exports
  `PB_ANDROID_KEYSTORE` and `PB_ANDROID_GRADLE_ARGS` (the `-Pandroid.injected.signing.*` Gradle arguments); `pb_android_sign <file>`
  signs and verifies an `.apk` (apksigner) or `.aab`/`.jar` (jarsigner).
* `debug_minutes` above 0 (at most 120): after the recipe, pass or fail, an SSH session into the runner (upterm, pinned by
  SHA-256; macOS, Linux and Windows) that only the keys in
  `keys/debug-authorized_keys` can join (the owner's key, and a debug-only key whose private half is in Connections Studio as the ssh instance `public-builder-debug`, so an AI on either PC can join through Connections' ssh tool). The connection command is sealed to `<PROJECT>/<run>-<attempt>/debug.pbenc` and
  uploaded at once (MicroCI's `ci_debug` opens it). The session ends when the minutes pass, when you type `exit`, or
  when you run `touch /tmp/pb-debug-end` in it; the run then seals and ships as usual, and the recipe decides PASS/FAIL.

The owner side is MicroHydra's `microci` plugin (`ci_run`, `ci_smoke`, `ci_status`, `ci_log`, `ci_keys`, `ci_sync`).
`ci_keys` onboards a project: its `PB_<ALIAS>_SOURCES` on every builder, then both B2 keys when missing (with no
repositories, only the B2 keys); `ci_sync` fills a builder that lacks a project. `ci_run` and `ci_smoke` take the run
id from the dispatch call itself (`return_run_details`).
