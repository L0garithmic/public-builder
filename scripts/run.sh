#!/usr/bin/env bash
# One build of a private commit. Every byte of output goes to a file that is sealed to the owner's key and stored in
# private S3; the public log gets one line: PASS|FAIL exit=N log=stored|NOT-stored [ship=<stage>[:<error code>]] t=<seconds>.
#
# Inputs:  $GITHUB_EVENT_PATH (project, ref, os, release, mode, inputs, secrets, debug_minutes, green, gate); PB_SOURCES; PB_SECRETS_BUNDLE (a
#          secrets run only); PB_AWS_ROLE_ARN, PB_S3_BUCKET, PB_S3_REGION; PB_APP_ID, PB_APP_KEY (the reader app).
# Sources: PB_SOURCES holds one line per private repo the build needs, <owner>/<repo>, the FIRST being the one to build,
#          all read through the builder's GitHub App (a line that still carries a deploy key is refused: exit 2).
#          The app (Contents: read, Metadata: read; its id PB_APP_ID, its private key PB_APP_KEY) mints one
#          installation token per owner at the start of the run, limited to exactly that owner's repos in the list and
#          to contents:read; it lasts an hour and is revoked when the recipe ends. The key is in a file only while the
#          JWT is signed. Git sends the token as an Authorization header for those repos only (http.<url>.extraHeader),
#          and their ssh URLs are rewritten to https, so https/ssh URLs (Cargo, npm, submodules) resolve through it.
# Gate:    a dispatch with gate=true runs the private repo's .public-builder/config.json "gate" commands first
#          (scripts/gate.py, in a throwaway copy of the checkout, 1800 s at most); a failure skips the recipe and the
#          public line adds phase=gate.
# Recipe:  the private repo's .public-builder/<macos|linux|windows>.sh, run from the checkout root with $PB_OUT
#          (shippable outputs) and $PB_WORK (scratch), and PB_RELEASE=1 when the dispatch asked for a release build
#          (the recipe then builds what ships, at its shipping profile), and PB_MODE=<mode> when the dispatch named
#          a mode (a project's own extra job, such as a long test; empty for the default build), and PB_INPUTS=<string>
#          plus PB_IN_<KEY upper-cased>=<value> per pair when it carried named inputs (the `inputs` input: empty or
#          key=value;key=value, keys sorted, key ^[a-z][a-z0-9_]{0,23}$, value ^[A-Za-z0-9._,:/-]{1,128}$, at most
#          10 pairs, at most 900 chars; a bad one fails with exit 5 and the value is never echoed to the public log).
#          Its exit code is the
#          result. Every recipe also gets PB_LIB (the folder of scripts/lib; a recipe opts in with . "$PB_LIB/pb.sh").
# Secrets: only on a dispatch with secrets on. PB_SECRETS_BUNDLE is base64 of a .tar.gz of one folder (a project's
#          signing files, a test account's password, an "env" file of KEY=VALUE lines). It is unpacked into
#          $WORK/secrets (mode 700); the recipe gets PB_SECRETS=<that folder> and each env line as an environment
#          variable; the folder, and whatever pb_apple_signing made (keychain, profiles), are removed after the recipe
#          and any debug session. A secret value is never written to the public log or a workflow command.
# Debug:   a dispatch with debug_minutes > 0 opens an SSH session (upterm) into the runner after the recipe ends,
#          that only the keys in keys/debug-authorized_keys can join. See debug_session below.
# Store:   GitHub OIDC -> a role that can only s3:PutObject into the bucket; no stored key.
# Seal:    pbenc1 = tar of format.txt, key.bin (RSA-OAEP of "<aes hex> <iv hex> <mac hex>"), data.ct (AES-256-CBC),
#          mac.txt (HMAC-SHA256 hex). Opened by MicroHydra's microci (ci_log).

# --- Nothing below this line reaches the job's stdout/stderr except say(). ---------------------------------------
exec 3>&1
WORK="${RUNNER_TEMP:-/tmp}/pb"
command -v cygpath >/dev/null 2>&1 && WORK="$(cygpath -u "$WORK")"   # Windows runners give D:\...; msys wants /d/...
rm -rf "$WORK"; mkdir -p "$WORK/ship"
LOG="$WORK/build.log"
exec >"$LOG" 2>&1
set -uo pipefail

# The ONLY path to the public log; also an annotation (no content either), which outlives the scrubbed log.
say() { printf '%s\n::notice title=result::%s\n' "$*" "$*" >&3; SAID=1; }
# A run dispatched with green=true ends green once the line is said, PASS or FAIL: the line is the result (MicroCI reads
# it), and a red job makes GitHub email and notify the dispatching account at every failed build (Michael, 2026-12-10).
# A run without it ends red on a failure, as before.
trap 'rc=$?; type cleanup_secrets >/dev/null 2>&1 && cleanup_secrets; [ -n "${SAID:-}" ] || say "FAIL exit=$rc log=NOT-stored ship=wrapper-aborted"; [ -z "${SAID:-}" ] || [ "${GREEN:-no}" != yes ] || exit 0' EXIT

now() { perl -MTime::HiRes=time -e 'printf "%.2f", time'; }
T0=$(now); TL=$T0
mark() { local t; t=$(now); echo "== t $1 $(perl -e "printf '%.2f', $t-$TL")"; TL=$t; }   # phase timing, private log

HERE="$(cd "$(dirname "$0")/.." && pwd)"
PUBKEY="$HERE/keys/log-recipient.pem"
PY=python3; command -v python3 >/dev/null 2>&1 || PY=python
py() { "$PY" "$@" | tr -d '\r'; }   # Windows' python ends lines with \r\n, which would ride into captured values
# release arrives as true/false (a boolean input; a string from an older dispatcher) or not at all (before it existed).
# mode arrives as a string, empty or absent for the default build. It is printed as "." when empty (so read keeps the
# fields apart) and as "!" when it is anything but 1-32 of a-z, 0-9 and "-" (a newline would otherwise end read's line
# early and pass the check below on its first line).
# secrets is a boolean like release; debug_minutes is 0-120 (a number, or its string), "!" when anything else.
read -r PROJECT REF OS_IN RELEASE MODE SECRETS DEBUG_MIN < <(py -c 'import json,re,sys;i=json.load(open(sys.argv[1]))["inputs"];m=str(i.get("mode") or "").strip();d=str(i.get("debug_minutes") or "0").strip();dm=re.fullmatch(r"([0-9]{1,3})(\.0+)?",d);print(i["project"],i["ref"],i["os"],"yes" if str(i.get("release","")).lower()=="true" else "no",m if re.fullmatch(r"[a-z0-9-]{1,32}",m) else ("." if not m else "!"),"yes" if str(i.get("secrets","")).lower()=="true" else "no",dm.group(1) if dm and int(dm.group(1))<=120 else "!")' "$GITHUB_EVENT_PATH")
[ "$MODE" = . ] && MODE=""
# inputs: a string, read in its own call so no value can shift the fields above. "." when empty, "!" when not a string
# or when it holds a newline (read would cut it); the rules are checked below.
NAMED=$(py -c 'import json,sys;v=json.load(open(sys.argv[1]))["inputs"].get("inputs");v="" if v is None else v;print("!" if not isinstance(v,str) or "\n" in v or "\r" in v else (v if v else "."))' "$GITHUB_EVENT_PATH")
GREEN=$(py -c 'import json,sys;print("yes" if str(json.load(open(sys.argv[1]))["inputs"].get("green","")).lower()=="true" else "no")' "$GITHUB_EVENT_PATH")
GATE=$(py -c 'import json,sys;print("yes" if str(json.load(open(sys.argv[1]))["inputs"].get("gate","")).lower()=="true" else "no")' "$GITHUB_EVENT_PATH")
[ "$NAMED" = . ] && NAMED=""
RUN_KEY="${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}"
echo "== public-builder: project=$PROJECT ref=$REF os=$OS_IN release=$RELEASE mode=${MODE:--} secrets=$SECRETS debug_minutes=$DEBUG_MIN run=$RUN_KEY"
[ -n "$NAMED" ] && [ "$NAMED" != '!' ] && echo "== inputs: $NAMED"   # this goes to the private log only
echo "== runner: $(uname -a)"

CODE=0; CFG_FAIL=0
fail() { echo "!! $1"; CODE=${2:-1}; [ "${2:-1}" != 2 ] || CFG_FAIL=1; }
[[ "$PROJECT" =~ ^[A-Z0-9_]{1,32}$ ]] || fail "bad project alias" 2
[[ "$REF" =~ ^[0-9a-f]{40}$ ]] || fail "ref must be a full 40-char sha" 2
[[ "$MODE" =~ ^[a-z0-9-]{0,32}$ ]] || fail "bad mode" 2
# Named inputs: re-validated here with the dispatcher's own rules. The value is never printed in the failure.
IN_KEYS=(); IN_VALS=()
if [ "$NAMED" = '!' ] || [ "${#NAMED}" -gt 900 ]; then fail "bad inputs (not a string, or over 900 chars)" 5
elif [ -n "$NAMED" ]; then
  IFS=';' read -r -a IN_PAIRS <<< "$NAMED"; PREV=""
  [ "${#IN_PAIRS[@]}" -le 10 ] || fail "bad inputs (more than 10 pairs)" 5
  for PAIR in "${IN_PAIRS[@]}"; do
    K="${PAIR%%=*}"; V="${PAIR#*=}"
    if [[ "$PAIR" != *=* ]] || ! [[ "$K" =~ ^[a-z][a-z0-9_]{0,23}$ ]] || ! [[ "$V" =~ ^[A-Za-z0-9._,:/-]{1,128}$ ]] || ! [[ "$K" > "$PREV" ]]; then
      fail "bad inputs (a pair breaks the key=value rules, or keys are not sorted and unique)" 5; IN_KEYS=(); IN_VALS=(); break
    fi
    PREV="$K"; IN_KEYS+=("$K"); IN_VALS+=("$V")
  done
fi
[ -n "${PB_SOURCES:-}" ] || fail "secret PB_${PROJECT}_SOURCES is empty or missing" 2
[ "$DEBUG_MIN" != "!" ] || { fail "bad debug_minutes (0-120)" 2; DEBUG_MIN=0; }
# The bundle is taken out of the environment at once; nothing below can pass it on.
BUNDLE="${PB_SECRETS_BUNDLE:-}"; unset PB_SECRETS_BUNDLE
SECDIR="$WORK/secrets"; PB_SECRETS_DIR=""; SECRET_ENV=()
if [ "$SECRETS" = yes ] && [ "$CODE" = 0 ]; then
  if [ -z "$BUNDLE" ]; then
    fail "secret PB_${PROJECT}_SECRETS is empty or missing" 2
  else
    mkdir -p "$SECDIR"; chmod 700 "$SECDIR"
    # tar sees base64 of a .tar.gz; entries must stay inside the folder (no absolute path, no ..).
    printf '%s' "$BUNDLE" | { base64 -d 2>/dev/null || base64 -D 2>/dev/null; } >"$WORK/secrets.tgz"
    if ! tar tzf "$WORK/secrets.tgz" >"$WORK/secrets.list" 2>/dev/null || [ ! -s "$WORK/secrets.list" ]; then
      fail "secrets bundle is not base64 of a .tar.gz" 2
    elif grep -qE '(^|/)\.\.(/|$)|^/' "$WORK/secrets.list"; then
      fail "secrets bundle has a path outside its folder" 2
    elif ! tar xzf "$WORK/secrets.tgz" -C "$SECDIR" 2>/dev/null; then
      fail "secrets bundle did not unpack" 2
    fi
    rm -f "$WORK/secrets.tgz" "$WORK/secrets.list"
    PB_SECRETS_DIR="$SECDIR"
    # A bundle that holds one folder (and no env file at its top) is that folder.
    if [ "$CODE" = 0 ] && [ ! -e "$SECDIR/env" ] && [ "$(ls -A "$SECDIR" | wc -l | tr -d ' ')" = 1 ] && [ -d "$SECDIR/$(ls -A "$SECDIR")" ]; then
      PB_SECRETS_DIR="$SECDIR/$(ls -A "$SECDIR")"
    fi
    if [ "$CODE" = 0 ] && [ -f "$PB_SECRETS_DIR/env" ]; then
      n=0
      while IFS= read -r line || [ -n "$line" ]; do
        n=$((n+1)); line="${line%$'\r'}"
        case "$line" in ''|'#'*) continue ;; esac
        k="${line%%=*}"
        if [ "$k" = "$line" ] || ! [[ "$k" =~ ^[A-Z][A-Z0-9_]{0,63}$ ]] || [[ "$k" =~ ^(PB_|GITHUB_|RUNNER_|ACTIONS_|AWS_) ]]; then
          fail "secrets env: line $n is not a usable KEY=VALUE" 2; break
        fi
        SECRET_ENV+=("$k=${line#*=}")
      done <"$PB_SECRETS_DIR/env"
    fi
    echo "== secrets: ${#SECRET_ENV[@]} env var(s), $(find "$SECDIR" -type f | wc -l | tr -d ' ') file(s)"
  fi
fi
BUNDLE=""
# The app's private key is taken out of the environment at once too; it is written to a file only to sign the JWT.
APP_KEY="${PB_APP_KEY:-}"; APP_ID="${PB_APP_ID:-}"; unset PB_APP_KEY
mark setup

# --- the reader app: one installation token per owner, for exactly that owner's repos in the list -----------------
# Nothing here prints a token, the JWT or the key, to either log; a failure names the owner, the stage and GitHub's
# HTTP status and message only.
APP_TOKENS=()
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
# gh_api <bearer> <method> <path> [json body]: prints the HTTP status (000 when unreachable); the body is in $API_BODY.
# (A status kept in a variable would be lost: callers run it in $(...), a subshell.)
API_BODY="$WORK/api.json"
gh_api() {
  curl -sS -o "$API_BODY" -w '%{http_code}' -X "$2" -H "Authorization: Bearer $1" -H "Accept: application/vnd.github+json" \
    -H "X-GitHub-Api-Version: 2022-11-28" ${4:+-H "Content-Type: application/json" --data "$4"} "https://api.github.com$3" 2>/dev/null || true
}
api_field() { py -c 'import json,sys
try: v=str(json.load(open(sys.argv[1])).get(sys.argv[2],"")); print(v[:120] if sys.argv[2]=="message" else v)
except Exception: print("")' "$API_BODY" "$1"; }
app_tokens() {
  [[ "$APP_ID" =~ ^[0-9]{1,12}$ ]] || { fail "the reader app's id (variable PB_APP_ID) is missing" 2; return; }
  [ -n "$APP_KEY" ] || { fail "the reader app's key (secret PB_APP_KEY) is missing" 2; return; }
  local kf="$WORK/app.pem" now hdr pl sig jwt owners o r names st id tok
  ( umask 077; printf '%s\n' "$APP_KEY" >"$kf" ); APP_KEY=""
  now=$(date +%s)
  hdr=$(printf '{"alg":"RS256","typ":"JWT"}' | b64url)
  pl=$(printf '{"iat":%d,"exp":%d,"iss":"%s"}' $((now-60)) $((now+540)) "$APP_ID" | b64url)
  sig=$(printf '%s.%s' "$hdr" "$pl" | openssl dgst -sha256 -sign "$kf" -binary 2>/dev/null | b64url)
  rm -f "$kf"
  [ -n "$sig" ] || { fail "the reader app's key did not sign (not a PEM private key?)" 2; return; }
  jwt="$hdr.$pl.$sig"
  owners=$(printf '%s\n' "${APP_REPOS[@]}" | cut -d/ -f1 | awk '!s[tolower($0)]++')
  for o in $owners; do
    names=(); for r in "${APP_REPOS[@]}"; do [ "$(printf '%s' "${r%%/*}" | tr A-Z a-z)" = "$(printf '%s' "$o" | tr A-Z a-z)" ] && names+=("${r#*/}"); done
    st=$(gh_api "$jwt" GET "/repos/$o/${names[0]}/installation"); id=$(api_field id)
    if [ "$st" != 200 ] || [ -z "$id" ]; then
      fail "the reader app is not installed for $o/${names[0]} (HTTP $st: $(api_field message))" 3
      # where it is installed (accounts and repository selection only), for the private log
      st=$(gh_api "$jwt" GET "/app/installations?per_page=100")
      echo "== the reader app's installations (HTTP $st): $(py -c 'import json,sys
try: print(", ".join("%s (%s, %s)" % (i["account"]["login"], i["account"]["type"], i["repository_selection"]) for i in json.load(open(sys.argv[1]))) or "none")
except Exception: print("unreadable")' "$API_BODY")"
      rm -f "$API_BODY"; return
    fi
    st=$(gh_api "$jwt" POST "/app/installations/$id/access_tokens" \
      "$(py -c 'import json,sys;print(json.dumps({"repositories":sys.argv[1:],"permissions":{"contents":"read"}}))' "${names[@]}")")
    tok=$(api_field token)
    [ "$st" = 201 ] && [ -n "$tok" ] || { fail "the reader app could not get a token for $o (${#names[@]} repo(s); HTTP $st: $(api_field message))" 3; rm -f "$API_BODY"; return; }
    rm -f "$API_BODY"
    APP_TOKENS+=("$tok")
    local hv; hv="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$tok" | openssl base64 -A)"
    for r in "${names[@]}"; do
      # http.<url> matches a URL's path whole segment by segment, so <repo> and <repo>.git are each named.
      for u in "https://github.com/$o/$r" "https://github.com/$o/$r.git"; do
        git config --global --add "http.$u.extraHeader" "$hv"
      done
      for from in "ssh://git@github.com/$o/$r" "git@github.com:$o/$r"; do
        git config --global --add "url.https://github.com/$o/$r.insteadOf" "$from"
      done
    done
    echo "== sources: app token for $o (${#names[@]} repo(s), contents:read, 1 h)"
  done
  jwt=""
}
# Revoke the run's app tokens (after the recipe and any debug session; the EXIT trap too). A failure only means the
# token lives out its hour.
revoke_tokens() {
  local t
  for t in ${APP_TOKENS[@]+"${APP_TOKENS[@]}"}; do gh_api "$t" DELETE /installation/token >/dev/null; done
  rm -f "$API_BODY"
  [ "${#APP_TOKENS[@]}" = 0 ] || echo "== sources: ${#APP_TOKENS[@]} app token(s) revoked"
  APP_TOKENS=()
}

# --- the repository list ---------------------------------------------------------------------------------------
export GIT_CONFIG_GLOBAL="$WORK/gitconfig"; : >"$GIT_CONFIG_GLOBAL"
MAIN_REPO=""; i=0; APP_REPOS=()
if [ "$CODE" = 0 ]; then
  while read -r repo key; do
    [ -n "$repo" ] || continue
    i=$((i+1))
    [[ "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || { fail "bad repo in sources line $i" 2; break; }
    [ -z "$key" ] || { fail "sources line $i carries a deploy key; builders read sources through the reader app only (ci_keys { project, repos })" 2; break; }
    [ -n "$MAIN_REPO" ] || MAIN_REPO="$repo"
    APP_REPOS+=("$repo")
  done <<<"$PB_SOURCES"
  [ -n "$MAIN_REPO" ] || fail "no sources" 2
fi
[ "$CODE" = 0 ] && app_tokens
# No prompt and no credential manager window: a repo the app does not cover fails at once.
export CARGO_NET_GIT_FETCH_WITH_CLI=true GIT_TERMINAL_PROMPT=0 GCM_INTERACTIVE=never
git config --global advice.detachedHead false

# --- checkout ---------------------------------------------------------------------------------------------------
SRC="$WORK/src"
if [ "$CODE" = 0 ]; then
  echo "== checkout $MAIN_REPO@$REF"
  { git init -q "$SRC" && git -C "$SRC" remote add origin "https://github.com/$MAIN_REPO" \
    && git -C "$SRC" fetch -q --depth 1 origin "$REF" && git -C "$SRC" checkout -q FETCH_HEAD; } || fail "checkout failed" 3
fi
# A submodule whose .gitmodules entry names a branch follows that branch's tip, never the commit the repo records (the
# owner, 2026-12-10: no Buddy app stays on a pinned MaterialBase). It is checked out at the tip and staged in this
# throwaway checkout's index, so the gate's copy and every later `git submodule update` in a recipe keep the tip.
if [ "$CODE" = 0 ] && [ -f "$SRC/.gitmodules" ]; then
  while read -r key branch; do
    [ -n "$branch" ] || continue
    name=${key#submodule.}; name=${name%.branch}
    path=$(git -C "$SRC" config -f .gitmodules --get "submodule.$name.path") || continue
    if git -C "$SRC" submodule update -q --init --remote -- "$path" && git -C "$SRC" add -- "$path"; then
      echo "== submodule $path follows $branch at $(git -C "$SRC/$path" rev-parse --short=12 HEAD)"
    else
      fail "submodule $path could not follow $branch" 3; break
    fi
  done < <(git -C "$SRC" config -f "$SRC/.gitmodules" --get-regexp '^submodule\..*\.branch$' 2>/dev/null)
fi
mark checkout

# --- recipe -----------------------------------------------------------------------------------------------------
case "${RUNNER_OS:-$(uname -s)}" in
  macOS|Darwin) FAMILY=macos ;; Windows|MINGW*|MSYS*) FAMILY=windows ;; *) FAMILY=linux ;;
esac
export PB_OUT="$WORK/out" PB_WORK="$WORK/scratch"; mkdir -p "$PB_OUT" "$PB_WORK"
RECIPE=".public-builder/$FAMILY.sh"
RELEASE_ENV=(); [ "$RELEASE" = yes ] && RELEASE_ENV=(PB_RELEASE=1)
[ -n "$MODE" ] && RELEASE_ENV+=(PB_MODE="$MODE")
# Named inputs reach the recipe as PB_INPUTS=<the string> and one PB_IN_<KEY>=<value> per pair (only after they validated).
IN_SCRUB=()
if [ "${#IN_KEYS[@]}" -gt 0 ]; then
  RELEASE_ENV+=(PB_INPUTS="$NAMED")
  for i in "${!IN_KEYS[@]}"; do
    K=$(printf '%s' "${IN_KEYS[$i]}" | tr 'a-z' 'A-Z'); RELEASE_ENV+=("PB_IN_$K=${IN_VALS[$i]}"); IN_SCRUB+=(-u "PB_IN_$K")
  done
fi
# What a recipe (and a debug shell) is told besides the cache credentials: the helper library's folder always; on a
# secrets run the unpacked folder and the env file's variables. Values are never echoed.
LIB_ENV=(PB_LIB="$HERE/scripts/lib")
[ -n "$PB_SECRETS_DIR" ] && LIB_ENV+=(PB_SECRETS="$PB_SECRETS_DIR")
SCRUB=(-u PB_SOURCES -u PB_SECRETS_BUNDLE -u PB_APP_ID -u PB_APP_KEY -u PB_AWS_ROLE_ARN -u PB_S3_BUCKET -u PB_S3_REGION
       -u ACTIONS_ID_TOKEN_REQUEST_URL -u ACTIONS_ID_TOKEN_REQUEST_TOKEN -u PB_RELEASE -u PB_MODE -u PB_INPUTS ${IN_SCRUB[@]+"${IN_SCRUB[@]}"} -u PB_SECRETS -u PB_LIB -u PB_B2_BUCKET -u PB_B2_CACHE -u PB_B2_TRUSTED)

# Undo what a secrets run put on the runner: the unpacked folder, the keychain and the profiles pb_apple_signing made.
cleanup_secrets() {
  local kind path nk=0 np=0
  revoke_tokens
  if [ -f "$PB_WORK/.pb-cleanup" ]; then
    while read -r kind path; do
      case "$kind" in
        keychain) command -v security >/dev/null 2>&1 && security delete-keychain "$path" >/dev/null 2>&1; rm -f "$path"; nk=$((nk+1)) ;;
        profile)  rm -f "$path"; np=$((np+1)) ;;
      esac
    done <"$PB_WORK/.pb-cleanup"
    rm -f "$PB_WORK/.pb-cleanup"
  fi
  [ ! -d "${SECDIR:-/nonexistent}" ] || { rm -rf "$SECDIR"; [ -e "$SECDIR" ] || echo "== cleanup: secrets folder removed, keychains deleted $nk, profiles removed $np"; }
}

# sts <session> <seconds> [session policy JSON]: OIDC -> AssumeRoleWithWebIdentity (unsigned, so curl, no aws CLI
# start). Sets AK SK ST, or STS_ERR to the stage that failed.
sts() {
  local jwt xml; STS_ERR=oidc
  jwt=$(curl -sf -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
    "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=sts.amazonaws.com" \
    | py -c 'import json,sys;print(json.load(sys.stdin)["value"])') || return 1
  STS_ERR=assume
  xml=$(curl -s --data-urlencode "Action=AssumeRoleWithWebIdentity" --data-urlencode "Version=2011-06-15" \
    --data-urlencode "RoleArn=$PB_AWS_ROLE_ARN" --data-urlencode "RoleSessionName=$1" \
    --data-urlencode "WebIdentityToken=$jwt" --data-urlencode "DurationSeconds=$2" \
    ${3:+--data-urlencode "Policy=$3"} "https://sts.$PB_S3_REGION.amazonaws.com/") || return 1
  read -r AK SK ST < <(printf '%s' "$xml" | py -c '
import re,sys
x=sys.stdin.read(); g=lambda t:(re.search("<%s>([^<]*)</%s>"%(t,t),x) or [None,""])[1]
c=g("Code"); print("ERR",c or "unknown","-") if c or not g("AccessKeyId") else print(g("AccessKeyId"),g("SecretAccessKey"),g("SessionToken"))')
  [ "$AK" != ERR ] || { STS_ERR="assume:$SK"; return 1; }
}

# Compile cache for the recipe, handed over as sccache's S3 settings (and the aws CLI's, for a recipe's own tarballs).
# Optional: a recipe that sets RUSTC_WRAPPER=sccache uses it; without it nothing changes. A failure only means a
# cold build. It lives on Backblaze B2 (S3-compatible; downloads ~$0.01/GB against S3's $0.09, about the same speed,
# measured 2026-12-05). Each project has two B2 keys, each limited to its own prefix: PB_<ALIAS>_B2 for
# cache/<PROJECT>/ and PB_<ALIAS>_B2T for trusted/<PROJECT>/. build.yml hands a release or secrets run only the
# trusted key (PB_B2_TRUSTED) and any other run only the plain one (PB_B2_CACHE), so a plain CI run (any commit) cannot plant what they restore.
# The bucket deletes every entry 14 days after it is written (pb_cache_save keeps the newest 2 copies of a cache). A project without a B2 key falls back to S3.
CACHE_ENV=()
B2E=https://s3.us-east-005.backblazeb2.com
B2K="${PB_B2_CACHE:-}" CP="cache/$PROJECT/$OS_IN"
if [ "$RELEASE" = yes ] || [ "$SECRETS" = yes ]; then B2K="${PB_B2_TRUSTED:-}" CP="trusted/$PROJECT/$OS_IN"; fi
if [ "$CODE" = 0 ] && [[ "$B2K" == ?*:?* ]] && [ -n "${PB_B2_BUCKET:-}" ]; then
  # The aws CLI (a recipe's own tarballs) on B2: the classic transfer client, which retries; the CRT one gave up on a
  # slow first byte after a full upload (AWS_ERROR_HTTP_RESPONSE_FIRST_BYTE_TIMEOUT) and stored nothing.
  printf '%s\n' '[default]' 'retry_mode = standard' 'max_attempts = 8' 's3 =' '  preferred_transfer_client = classic' \
    >"$WORK/aws-b2.cfg"
  CACHE_ENV=(AWS_ACCESS_KEY_ID="${B2K%%:*}" AWS_SECRET_ACCESS_KEY="${B2K#*:}" AWS_REGION=us-east-005 AWS_CONFIG_FILE="$WORK/aws-b2.cfg"
    AWS_ENDPOINT_URL="$B2E" AWS_REQUEST_CHECKSUM_CALCULATION=when_required AWS_RESPONSE_CHECKSUM_VALIDATION=when_required
    SCCACHE_BUCKET="$PB_B2_BUCKET" SCCACHE_REGION=us-east-005 SCCACHE_ENDPOINT="$B2E" SCCACHE_S3_KEY_PREFIX="$CP/"
    PB_CACHE=s3)
  echo "== cache b2 $CP"
elif [ "$CODE" = 0 ] && [ -n "${PB_AWS_ROLE_ARN:-}" ]; then
  CP="cache/$PROJECT/$OS_IN"
  # A release or secrets run reads and writes its own prefix: a plain CI run (any commit) cannot plant what they restore.
  if [ "$RELEASE" = yes ] || [ "$SECRETS" = yes ]; then CP="cache/$PROJECT/$OS_IN-trusted"; fi
  # ListBucket only makes a missing cache entry a 404 rather than a 403 (sccache needs that); it shows key names, never content.
  POL='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject","s3:DeleteObject"],"Resource":"arn:aws:s3:::'"$PB_S3_BUCKET/$CP"'/*"},{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::'"$PB_S3_BUCKET"'"}]}'
  if sts "pbc-$RUN_KEY" 14400 "$POL"; then
    CACHE_ENV=(AWS_ACCESS_KEY_ID="$AK" AWS_SECRET_ACCESS_KEY="$SK" AWS_SESSION_TOKEN="$ST" AWS_REGION="$PB_S3_REGION"
      SCCACHE_BUCKET="$PB_S3_BUCKET" SCCACHE_REGION="$PB_S3_REGION" SCCACHE_S3_KEY_PREFIX="$CP/" PB_CACHE=s3)
    echo "== cache s3 $CP"
  else
    echo "== cache unavailable ($STS_ERR)"
  fi
fi
mark cache-creds

TIMED_OUT=

# limited <seconds> <dir> <command...>: run it in <dir> under a time limit that works the same on every runner OS (Linux,
# macOS, Windows x64 and ARM; perl's alarm does not on Windows, where a blocked recipe ran until GitHub cancelled the job
# at 150 minutes and left no log). The command runs in the background and this shell watches the clock; when the limit
# passes its whole process tree is ended, CODE is 124 and TIMED_OUT the limit; everything below (the sealed log and
# outputs, the public line) still runs.
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) RWIN=1 ;; *) RWIN= ;; esac
limited() {
  local limit=$1 dir=$2 start=$SECONDS pid wp out=
  shift 2
  [ -n "$RWIN" ] || set -m          # unix: the command leads its own process group, so one kill reaches its tree
  ( cd "$dir" && exec "$@" ) </dev/null &
  pid=$!
  [ -n "$RWIN" ] || set +m
  while kill -0 "$pid" 2>/dev/null; do
    if [ $((SECONDS - start)) -ge "$limit" ]; then
      out=$limit; echo "== TIMED OUT after ${limit}s: ending its process tree"
      if [ -n "$RWIN" ]; then
        wp=$(cat "/proc/$pid/winpid" 2>/dev/null)
        [ -z "$wp" ] || taskkill //F //T //PID "$wp" 2>&1
        kill -9 "$pid" 2>/dev/null
      else
        kill -TERM -- "-$pid" 2>/dev/null; sleep 3; kill -KILL -- "-$pid" 2>/dev/null; kill -9 "$pid" 2>/dev/null
      fi
      break
    fi
    sleep 1
  done
  wait "$pid" 2>/dev/null; CODE=$?
  [ -z "$out" ] || { CODE=124; TIMED_OUT=$out; }
}

# --- gate (gate=true) --------------------------------------------------------------------------------------------
# The project's own compile-and-lint commands, before the recipe, in a copy of the checkout (the recipe's tree stays
# untouched). It gets neither the secrets bundle nor the cache key.
GATE_FAILED=; GATE_S=0
if [ "$CODE" = 0 ] && [ "$GATE" = yes ]; then
  echo "== gate"
  PBASH=; [ -z "$RWIN" ] || PBASH="$(cygpath -w "$(command -v bash)")"
  gstart=$SECONDS
  if cp -a "$SRC" "$WORK/gate"; then
    limited 1800 "$WORK/gate" env "${SCRUB[@]}" "${LIB_ENV[0]}" ${PBASH:+PB_BASH="$PBASH"} "$PY" "$HERE/scripts/gate.py" "$WORK/gate"
  else
    CODE=1
  fi
  GATE_S=$((SECONDS - gstart))
  rm -rf "$WORK/gate"
  [ "$CODE" = 0 ] || { GATE_FAILED=1; echo "== gate exit $CODE: the recipe was not run"; }
  mark gate
fi

if [ "$CODE" = 0 ]; then
  if [ ! -f "$SRC/$RECIPE" ]; then
    fail "no $RECIPE in the source" 4
  elif [ -n "$MODE" ] && ! grep -q 'PB_MODE' "$SRC/$RECIPE"; then
    # A recipe that never reads PB_MODE would run its default build and pass, reading as if the mode had run.
    fail "$RECIPE has no modes (it never reads PB_MODE)" 4
  else
    echo "== recipe $RECIPE${RELEASE_ENV[@]+ (${RELEASE_ENV[*]})}"
    # The recipe never sees the sources list, the app's key, the store's names or the OIDC request token; it gets only the
    # cache-scoped credentials above. Its time limit is 7800 s, or the project's .public-builder/config.json
    # "recipe_timeout_seconds": a number, or an object keyed by mode ("" for the default build); never over 7800 and
    # never under 10, and a long gate leaves it less (the job itself ends at 150 minutes).
    RLIMIT=$(py -c 'import json,sys
d=7800
try:
    v=json.load(open(sys.argv[1])).get("recipe_timeout_seconds",d)
    if isinstance(v,dict): v=v.get(sys.argv[2],d)
    v=int(v)
except Exception: v=d
print(min(d,max(10,v)))' "$SRC/.public-builder/config.json" "$MODE" 2>/dev/null)
    [[ "$RLIMIT" =~ ^[0-9]+$ ]] || RLIMIT=7800
    [ "$RLIMIT" -le $((8100 - GATE_S)) ] || RLIMIT=$((8100 - GATE_S))
    limited "$RLIMIT" "$SRC" env "${SCRUB[@]}" \
        ${CACHE_ENV[@]+"${CACHE_ENV[@]}"} ${RELEASE_ENV[@]+"${RELEASE_ENV[@]}"} "${LIB_ENV[@]}" \
        ${SECRET_ENV[@]+"${SECRET_ENV[@]}"} \
        bash "$RECIPE"
    echo "== recipe exit $CODE"
  fi
fi
mark recipe

# --- seal and ship ----------------------------------------------------------------------------------------------
SHIP_ERR=""
seal() {  # seal <plain file> <out .pbenc>
  SHIP_ERR=seal
  local d k iv m; d="$(mktemp -d "$WORK/seal.XXXX")"
  k=$(openssl rand -hex 32); iv=$(openssl rand -hex 16); m=$(openssl rand -hex 32)
  openssl enc -aes-256-cbc -K "$k" -iv "$iv" -in "$1" -out "$d/data.ct" || return 1
  openssl dgst -sha256 -hmac "$m" "$d/data.ct" | awk '{print $NF}' >"$d/mac.txt" || return 1
  printf '%s %s %s' "$k" "$iv" "$m" | openssl pkeyutl -encrypt -pubin -inkey "$PUBKEY" \
    -pkeyopt rsa_padding_mode:oaep -out "$d/key.bin" || return 1
  printf 'pbenc1\n' >"$d/format.txt"
  ( cd "$d" && tar cf "$2" format.txt key.bin data.ct mac.txt ) || return 1
  rm -rf "$d"
}

# aws_code <the aws CLI's output>: the one word of it that may go on the public line. The error code AWS answered (SlowDown,
# ExpiredToken), letters only, or a fixed word: network, noaws (no CLI), other. Never the text itself: it names the bucket,
# the key and the endpoint. The CLI has two transfer clients and picks one itself: the classic one writes "(SlowDown) when
# calling", the CRT one AWS_ERROR_S3_SLOW_DOWN, which is turned into the same SlowDown.
aws_code() {
  local LC_ALL=C re='An error occurred \(([A-Za-z]+)\) when calling'
  if [[ "$1" =~ $re ]] && [ "${#BASH_REMATCH[1]}" -le 40 ]; then echo "${BASH_REMATCH[1]}"; return; fi
  re='AWS_ERROR_S3_([A-Z_]+)'
  if [[ "$1" =~ $re ]] && [ "${#BASH_REMATCH[1]}" -le 40 ]; then
    printf '%s\n' "${BASH_REMATCH[1]}" | perl -pe 's/_*([A-Z]+)_*/\u\L$1/g'; return
  fi
  case "$1" in
    *"command not found"*) echo noaws ;;
    *"onnect to the endpoint"*|*"onnect timeout"*|*"ead timeout"*|*"onnection was closed"*|*"onnection reset"*|*"onnection broken"*|*"onnection aborted"*|*"SSL validation failed"*|*"HTTP Client raised"*|*AWS_IO_*|*AWS_ERROR_HTTP_*) echo network ;;
    *) echo other ;;
  esac
}

# One recursive upload of the sealed files, tried 5 times with 120 s of waiting in all, each try with new credentials (one
# S3 error lost run 47984726064's log, 2026-12-08; three tries over 30 s on the same credentials lost run 51178998550's,
# 2026-12-22). Stored means the CLI said "upload:" for every file: its classic client exits 0, silently, when the connection
# drops (aws-cli 2.42.5, seen 2026-12-22). A failure leaves SHIP_ERR as the last try's: oidc, assume[:<code>], put:<code>, or
# put:unconfirmed for that silent exit.
ship() {
  local wait out rc files re='^[a-z]+(:[A-Za-z]+)?$'
  files=$(ls "$WORK/ship" | wc -l)
  for wait in 10 20 30 60 0; do
    if sts "pb-$RUN_KEY" 900; then
      out=$(AWS_ACCESS_KEY_ID="$AK" AWS_SECRET_ACCESS_KEY="$SK" AWS_SESSION_TOKEN="$ST" \
        aws s3 cp --recursive --no-progress --region "$PB_S3_REGION" "$WORK/ship" "s3://$PB_S3_BUCKET/$PREFIX/" 2>&1); rc=$?
      if [ "$rc" != 0 ]; then SHIP_ERR="put:$(aws_code "$out")"
      elif [ "$(grep -c '^upload: ' <<<"$out")" -eq "$files" ]; then return 0
      else SHIP_ERR=put:unconfirmed; fi
    else
      SHIP_ERR=$STS_ERR
      [[ "$SHIP_ERR" =~ $re ]] || SHIP_ERR=assume:other
    fi
    sleep "$wait"
  done
  return 1
}

PREFIX="$PROJECT/$RUN_KEY"
[[ "$PROJECT" =~ ^[A-Z0-9_]{1,32}$ ]] || PREFIX="_invalid/$RUN_KEY"

# --- debug session (debug_minutes > 0) ----------------------------------------------------------------------------
# After the recipe, whatever its result, an SSH session into the runner that ONLY the keys in keys/debug-authorized_keys
# can join. Tool: upterm (owenthereal/upterm), a Go binary built for macOS and Linux, x64 and ARM, whose --authorized-keys
# lets only the listed keys in, with --detach/--accept for a runner nobody sits at. The release tarball is pinned by the
# SHA-256 below (each checked by downloading it once and hashing it, and against the digests GitHub shows for the assets).
# The connection command is sealed to <PROJECT>/<RUN_KEY>/debug.pbenc and uploaded at once. The session ends when
# debug_minutes pass, when the shell is exited (type exit), when /tmp/pb-debug-end exists (touch it from the session),
# or at the job's timeout. Windows runners host it under Git Bash (upterm_windows_*, SHA-256 pinned; proven from the owner's PC on windows-2025).
UPTERM_VER=0.41.1
DEBUG_END_FILE=/tmp/pb-debug-end

debug_note() {  # debug_note <text>: seal it as debug.pbenc and upload that file now, so ci_debug can read it while the session is up
  case "$1" in "no session"*) echo "== debug: $1" ;; esac
  printf '%s\n' "$1" >"$WORK/debug.txt"
  if seal "$WORK/debug.txt" "$WORK/ship/debug.pbenc" && sts "pbd-$RUN_KEY" 900 \
     && AWS_ACCESS_KEY_ID="$AK" AWS_SECRET_ACCESS_KEY="$SK" AWS_SESSION_TOKEN="$ST" \
        aws s3 cp --only-show-errors --region "$PB_S3_REGION" "$WORK/ship/debug.pbenc" "s3://$PB_S3_BUCKET/$PREFIX/debug.pbenc"; then
    echo "== debug: note uploaded"
  else
    echo "!! debug: the note could not be sealed or uploaded"
  fi
  rm -f "$WORK/debug.txt"
}

np() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi; }
debug_session() {  # debug_session <minutes>
  local exe="" mins="$1" keys="$HERE/keys/debug-authorized_keys" asset="" sha="" d line n=0 ok=0 bad="" got json cmd wp end_at until_s nl=$'\n' quiet=()
  case "$FAMILY/$(uname -m)" in
    macos/arm64)   asset=upterm_darwin_arm64; sha=47076b7012ec914d403e6c8d91de80732ac8d6dba5e8d62439f1bfcce5f15c86 ;;
    macos/x86_64)  asset=upterm_darwin_amd64; sha=fc4b80d3f57b42b4addf5c4b182ea16334d6e1196e988b9ea0ff69a123709b17 ;;
    linux/x86_64)  asset=upterm_linux_amd64;  sha=3007d4ce09e9f70a390e1b52e5a0b591fc9fa473196ca76d8f72b5f1cd723b31 ;;
    linux/aarch64|linux/arm64) asset=upterm_linux_arm64; sha=25353fd52538acb9b2a5c95f2d9d3caa6df14f50413c2a56f33cded83b9bc1e9 ;;
    windows/*)
      case "$OS_IN" in
        *arm*) asset=upterm_windows_arm64; sha=a9991e47dc90309e7d76894a9f1ee35f2f727fbafdc603b4ee7042b6dbb55a24 ;;
        *)     asset=upterm_windows_amd64; sha=7d50afedb81aa91cedadf774ec2a9cad949d1081f3a8383c2bb47be4ab11afc6 ;;
      esac; exe=.exe ;;
    *) debug_note "no session: no pinned upterm build for $FAMILY/$(uname -m)"; return 0 ;;
  esac
  # Never open a session unless at least one key is listed and every listed line is a valid public key.
  while IFS= read -r line || [ -n "$line" ]; do
    n=$((n+1)); line="${line%$'\r'}"
    case "$line" in ''|'#'*) continue ;; esac
    case "$line" in ssh-*|ecdsa-*|sk-*) ;; *) bad=$n; break ;; esac
    printf '%s\n' "$line" >"$WORK/k1.pub"
    ssh-keygen -l -f "$WORK/k1.pub" >/dev/null 2>&1 || { bad=$n; break; }
    ok=$((ok+1))
  done <"$keys"
  rm -f "$WORK/k1.pub"
  if [ -n "$bad" ] || [ "$ok" = 0 ]; then
    debug_note "no session: keys/debug-authorized_keys ${bad:+has an unusable line $bad}${bad:-lists no key}. A session is never opened without a valid key list."
    return 0
  fi
  d="$WORK/upterm"; mkdir -p "$d"
  if ! curl -fsSL --retry 3 -o "$d/u.tgz" "https://github.com/owenthereal/upterm/releases/download/v$UPTERM_VER/$asset.tar.gz"; then
    debug_note "no session: the upterm download failed"; return 0
  fi
  got=$(openssl dgst -sha256 "$d/u.tgz" | awk '{print $NF}')
  if [ "$got" != "$sha" ]; then debug_note "no session: the upterm download did not match its pinned SHA-256"; return 0; fi
  tar xzf "$d/u.tgz" -C "$d" "upterm$exe" && chmod +x "$d/upterm$exe" || { debug_note "no session: upterm did not unpack"; return 0; }

  # The relay's host key is pinned (the key upterm publishes for uptermd.upterm.dev, in the pinned release's README).
  echo '@cert-authority uptermd.upterm.dev ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICiecex8Dq718eSe1CCLgLvDmI7AagvCtax7brPFWkh4' >"$d/known_hosts"
  # On macOS upterm shows a desktop notification for each guest and waits for it: terminal-notifier when there is one,
  # else osascript, which never returned on a runner just out of four browsers (web-live), and every later guest's
  # command then hung with its input unread (2026-12-22). A terminal-notifier that does nothing goes first on its PATH.
  if [ "$FAMILY" = macos ]; then
    mkdir -p "$d/quiet" && printf '#!/bin/sh\nexit 0\n' >"$d/quiet/terminal-notifier" && chmod +x "$d/quiet/terminal-notifier"
    quiet=(PATH="$d/quiet:$PATH")
  fi
  # The shell starts in the checkout with the recipe's environment (and none of the builder's own secrets).
  json=$( { cd "$SRC" 2>/dev/null || cd "$WORK"; } && env "${SCRUB[@]}" \
      ${CACHE_ENV[@]+"${CACHE_ENV[@]}"} ${RELEASE_ENV[@]+"${RELEASE_ENV[@]}"} "${LIB_ENV[@]}" ${SECRET_ENV[@]+"${SECRET_ENV[@]}"} \
      ${quiet[@]+"${quiet[@]}"} "$d/upterm$exe" host --detach --accept --known-hosts "$(np "$d/known_hosts")" --full-access --name pb-debug \
        --authorized-keys "$(np "$keys")" -o json -- bash -l </dev/null 2>"$WORK/upterm.err" )
  cmd=$(printf '%s' "$json" | py -c '
import json,sys
def find(o,k):
    if isinstance(o,dict):
        if isinstance(o.get(k),str) and o[k]: return o[k]
        for v in o.values():
            r=find(v,k)
            if r: return r
    if isinstance(o,list):
        for v in o:
            r=find(v,k)
            if r: return r
d=json.load(sys.stdin); print(find(d,"sshCommand") or find(d,"joinCommand") or "")' 2>/dev/null)
  if [ -z "$cmd" ]; then
    # upterm's own complaint goes to the sealed log only (it holds no secret: no key, no env).
    sed -e 's/^/   upterm: /' "$WORK/upterm.err" 2>/dev/null | head -20
    debug_note "no session: upterm did not start a session"; return 0
  fi

  end_at=$(( $(date +%s) + mins*60 ))
  until_s=$(perl -e 'print scalar gmtime shift' "$end_at")
  rm -f "$DEBUG_END_FILE"
  debug_note "connect: $cmd${nl}Only the keys in keys/debug-authorized_keys can join (ssh uses your own key).${nl}The session ends at $until_s UTC at the latest (debug_minutes=$mins).${nl}To end it sooner: type exit in the session, or run: touch $DEBUG_END_FILE${nl}The shell starts in the checkout with the recipe's environment (PB_OUT, PB_WORK, PB_LIB; PB_SECRETS on a secrets run). The run seals and ships after the session; PASS or FAIL is the recipe's result."
  echo "== debug: session up until $until_s UTC"
  "$d/upterm$exe" session wait pb-debug >/dev/null 2>&1 &
  wp=$!
  while kill -0 "$wp" 2>/dev/null; do
    if [ -e "$DEBUG_END_FILE" ]; then echo "== debug: ended by $DEBUG_END_FILE"; break; fi
    if [ "$(date +%s)" -ge "$end_at" ]; then echo "== debug: time is up"; break; fi
    sleep 3
  done
  "$d/upterm$exe" session stop pb-debug >/dev/null 2>&1
  kill "$wp" 2>/dev/null; wait "$wp" 2>/dev/null
  rm -f "$DEBUG_END_FILE"
  echo "== debug: session closed"
  return 0
}

[ "$DEBUG_MIN" -gt 0 ] && [ "$CFG_FAIL" = 0 ] && debug_session "$DEBUG_MIN"
mark debug
cleanup_secrets
if [ -n "$(ls -A "$PB_OUT" 2>/dev/null)" ]; then
  # COPYFILE_DISABLE: macOS tar would add an AppleDouble ._<name> beside every file that has extended attributes.
  COPYFILE_DISABLE=1 tar czf "$WORK/outputs.tgz" -C "$PB_OUT" . && seal "$WORK/outputs.tgz" "$WORK/ship/outputs.pbenc" || echo "!! outputs not sealed"
fi
mark seal-outputs
echo "== t total $(perl -e "printf '%.2f', $(now)-$T0")"
exec >/dev/null 2>&1          # the log is closed; nothing more is written to it
SHIPPED=no
seal "$LOG" "$WORK/ship/log.pbenc" && ship && SHIPPED=ok
T=$(perl -e "printf '%.0f', $(now)-$T0")
rm -rf "$WORK"

if [ "$CODE" = 0 ] && [ "$SHIPPED" = ok ]; then RESULT=PASS; else RESULT=FAIL; fi
[ "$SHIPPED" = ok ] || [ "$CODE" != 0 ] || CODE=70
if [ "$SHIPPED" = ok ]; then STORE=stored; else STORE="NOT-stored ship=$SHIP_ERR"; fi
say "$RESULT exit=$CODE${TIMED_OUT:+ timeout=${TIMED_OUT}s}${GATE_FAILED:+ phase=gate} log=$STORE t=${T}s"
[ "$GREEN" = yes ] && exit 0   # green=true: the line above is the result; see the trap
exit "$CODE"
