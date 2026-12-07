#!/usr/bin/env bash
# Helpers a recipe opts into with:  . "$PB_LIB/pb.sh"
# Everything printed here goes to the recipe's output, which is sealed to the owner's key; still, nothing here prints
# a secret value or key material.
#
#   pb_cache_restore <name> <key> <dir>   unpack the cache <name>-<key> into <dir>; returns 1 on a miss or when the cache is unavailable
#   pb_cache_save    <name> <key> <dir>   pack <dir> as the cache <name>-<key>; never fails the build (always returns 0)
#   pb_apple_signing                      macOS, secrets run: keychain + p12 + provisioning profiles; exports PB_KEYCHAIN, PB_KEYCHAIN_PASSWORD
#   pb_android_signing                    any OS, secrets run: opens the bundle's one .jks/.keystore (env: ANDROID_KEYSTORE_PASSWORD,
#                                         ANDROID_KEY_ALIAS, ANDROID_KEY_PASSWORD); exports PB_ANDROID_KEYSTORE, PB_ANDROID_GRADLE_ARGS
#   pb_android_sign  <file>               sign a built .apk (apksigner) or .aab/.jar (jarsigner) with that keystore and verify it
#
# Cache objects live at s3://$SCCACHE_BUCKET/${SCCACHE_S3_KEY_PREFIX}<name>/<key>.tar.<zst|gz>, written with the
# cache-scoped credentials run.sh hands over (PB_CACHE=s3). Keys that change when the inputs change (a lockfile's
# hash) make a stale cache a plain miss.
#
# Retention (pb_cache_save): after an upload, the copies of that name (objects <name>/* in the run's own prefix) are
# pruned: all but the newest 2 are deleted (never one under an hour old, so runs side by side keep each other's), and the second-newest too when it is over 7 days old, so the newest copy
# lives until the bucket's own lifecycle removes it (14 days on the live Backblaze bucket since 2026-12-05; a delete through Backblaze's S3 API hides the file and the lifecycle removes it a day later, so keys without deleteFiles prune too). Each name has its own sub-prefix (<name>/), so caches named cargo and cargo-registry never share a pool. A key that cannot
# delete is said once and the build goes on.

_pb_say() { printf '== pb: %s\n' "$*"; }

_pb_cache_ready() {  # _pb_cache_ready <fn> <name> <key> -> 0 when the cache can be used
  local fn="$1"
  if [ "${PB_CACHE:-}" != s3 ] || [ -z "${SCCACHE_BUCKET:-}" ]; then
    _pb_say "$fn: cache unavailable (this run has no cache credentials)"; return 1
  fi
  command -v aws >/dev/null 2>&1 || { _pb_say "$fn: cache unavailable (no aws CLI on this runner)"; return 1; }
  [[ "$2" =~ ^[A-Za-z0-9._-]{1,64}$ ]] || { _pb_say "$fn: bad cache name (use A-Z a-z 0-9 . _ -, up to 64)"; return 1; }
  [[ "$3" =~ ^[A-Za-z0-9._-]{1,128}$ ]] || { _pb_say "$fn: bad cache key (use A-Z a-z 0-9 . _ -, up to 128)"; return 1; }
  return 0
}

pb_cache_restore() {
  local name="${1:-}" key="${2:-}" dir="${3:-}"
  [ -n "$dir" ] || { _pb_say "pb_cache_restore: usage: <name> <key> <dir>"; return 1; }
  _pb_cache_ready pb_cache_restore "$name" "$key" || return 1
  local base="s3://$SCCACHE_BUCKET/${SCCACHE_S3_KEY_PREFIX:-}$name/$key" ext
  mkdir -p "$dir" || return 1
  for ext in zst gz; do
    [ "$ext" = zst ] && ! command -v zstd >/dev/null 2>&1 && continue
    if ( set -o pipefail
         if [ "$ext" = zst ]; then
           aws s3 cp --only-show-errors "$base.tar.zst" - 2>/dev/null | zstd -d -q | tar -xf - -C "$dir"
         else
           aws s3 cp --only-show-errors "$base.tar.gz" - 2>/dev/null | tar -xzf - -C "$dir"
         fi ) 2>/dev/null; then
      _pb_say "cache $name-$key: restored ($ext)"; return 0
    fi
  done
  _pb_say "cache $name-$key: miss"
  return 1
}

# _pb_epoch <ISO-8601 timestamp> -> seconds since 1970 (UTC) on stdout; pure bash, so it is the same on every runner.
_pb_epoch() {
  local t="${1:0:19}" y m d H M S a yy mm days
  [[ "$t" =~ ^([0-9]{4})-([0-9]{2})-([0-9]{2})[T\ ]([0-9]{2}):([0-9]{2}):([0-9]{2})$ ]] || return 1
  y=$((10#${BASH_REMATCH[1]})) m=$((10#${BASH_REMATCH[2]})) d=$((10#${BASH_REMATCH[3]}))
  H=$((10#${BASH_REMATCH[4]})) M=$((10#${BASH_REMATCH[5]})) S=$((10#${BASH_REMATCH[6]}))
  a=$(( (14 - m) / 12 )); yy=$(( y + 4800 - a )); mm=$(( m + 12*a - 3 ))
  days=$(( d + (153*mm + 2)/5 + 365*yy + yy/4 - yy/100 + yy/400 - 32045 - 2440588 ))
  echo $(( days*86400 + H*3600 + M*60 + S ))
}

# _pb_cache_prune <name> <just-saved-object-key>: the retention policy above; never fails.
_pb_cache_prune() {
  local name="$1" mine="$2" pre="${SCCACHE_S3_KEY_PREFIX:-}" list line k t n=0 now age second_key="" second_t="" err
  local keys=() del=()
  list="$(aws s3api list-objects-v2 --bucket "$SCCACHE_BUCKET" --prefix "$pre$name/" \
            --query 'Contents[].[LastModified,Key]' --output text 2>/dev/null | tr -d '\r')" || list=""
  while IFS=$'\t' read -r t k; do
    case "$k" in *.tar.zst|*.tar.gz) keys+=("$t $k") ;; esac
  done <<<"$list"
  [ "${#keys[@]}" -gt 0 ] || return 0
  # Newest first (ISO timestamps sort as text).
  while IFS= read -r line; do
    n=$((n+1)); k="${line#* }"; t="${line%% *}"
    if [ "$n" -ge 3 ] && [ "$k" != "$mine" ]; then
      # never a copy under an hour old: runs side by side (copies, planes) each save theirs and would prune each other's
      if ! { age="$(_pb_epoch "$t")" && [ $(( $(date -u +%s) - age )) -lt 3600 ]; }; then del+=("$k"); fi
    elif [ "$n" = 2 ]; then second_key="$k" second_t="$t"; fi
  done < <(printf '%s\n' "${keys[@]}" | sort -r)
  if [ -n "$second_key" ] && [ "$second_key" != "$mine" ]; then
    now="$(date -u +%s)"
    if t="$(_pb_epoch "$second_t")" && age=$(( now - t )) && [ "$age" -gt $((7*86400)) ]; then del+=("$second_key"); fi
  fi
  [ "${#del[@]}" -gt 0 ] || { _pb_say "cache $name: ${#keys[@]} cop$([ "${#keys[@]}" = 1 ] && echo y || echo ies) kept, nothing to prune"; return 0; }
  n=0
  for k in "${del[@]}"; do
    if err="$(aws s3api delete-object --bucket "$SCCACHE_BUCKET" --key "$k" 2>&1 >/dev/null)"; then n=$((n+1))
    else
      case "$err" in *AccessDenied*|*Forbidden*|*403*|*nauthorized*|*not\ entitled*) _pb_say "cache $name: prune skipped (these credentials cannot delete; the bucket's lifecycle removes old copies)" ;;
        *) _pb_say "cache $name: prune stopped (a delete failed); the build goes on" ;; esac
      return 0
    fi
  done
  _pb_say "cache $name: pruned $n old cop$([ "$n" = 1 ] && echo y || echo ies); newest $((${#keys[@]}-n)) kept"
  return 0
}

pb_cache_save() {
  local name="${1:-}" key="${2:-}" dir="${3:-}"
  [ -n "$dir" ] || { _pb_say "pb_cache_save: usage: <name> <key> <dir>"; return 0; }
  _pb_cache_ready pb_cache_save "$name" "$key" || return 0
  [ -d "$dir" ] || { _pb_say "pb_cache_save: $dir is not a folder; nothing saved"; return 0; }
  # The cache is plaintext in S3: never the secrets, the keychain or profile folders, or a folder holding them or the work folder (a subfolder of the work folder is fine).
  local d p r
  d="$(cd "$dir" && pwd -P)" || return 0
  for p in "${PB_SECRETS:-}" "${PB_WORK:-}" "$HOME/Library/Keychains" "$HOME/Library/MobileDevice"; do
    [ -n "$p" ] && [ -e "$p" ] || continue
    r="$(cd "$p" 2>/dev/null && pwd -P)" || continue
    [ "$p" = "${PB_WORK:-}" ] || case "$d/" in "$r"/*) _pb_say "pb_cache_save: $dir is inside the secrets or a keychain folder; nothing saved"; return 0 ;; esac
    case "$r/" in "$d"/*) _pb_say "pb_cache_save: $dir holds a secrets or work folder; nothing saved"; return 0 ;; esac
  done
  local base="s3://$SCCACHE_BUCKET/${SCCACHE_S3_KEY_PREFIX:-}$name/$key" ext=gz
  command -v zstd >/dev/null 2>&1 && ext=zst
  if ( set -o pipefail
       if [ "$ext" = zst ]; then
         COPYFILE_DISABLE=1 tar -cf - -C "$dir" . | zstd -q -T0 -3 | aws s3 cp --only-show-errors - "$base.tar.zst"
       else
         COPYFILE_DISABLE=1 tar -czf - -C "$dir" . | aws s3 cp --only-show-errors - "$base.tar.gz"
       fi ); then
    _pb_say "cache $name-$key: saved ($ext)"
    _pb_cache_prune "$name" "${SCCACHE_S3_KEY_PREFIX:-}$name/$key.tar.$ext" || true
  else
    _pb_say "cache $name-$key: not saved (upload failed); the build goes on"
  fi
  return 0
}

# pb_apple_signing: needs a secrets run (PB_SECRETS) on macOS. Exits the function with 1 and names the cause.
pb_apple_signing() {
  [ "$(uname -s)" = Darwin ] || { _pb_say "pb_apple_signing: macOS only"; return 1; }
  [ -n "${PB_SECRETS:-}" ] && [ -d "$PB_SECRETS" ] || { _pb_say "pb_apple_signing: not a secrets run (PB_SECRETS is not set)"; return 1; }
  [ -n "${PB_WORK:-}" ] || { _pb_say "pb_apple_signing: PB_WORK is not set"; return 1; }

  local p12 p12s=() f pw kc kcpw line old=() prof uuid plist name team appid dir
  while IFS= read -r f; do p12s+=("$f"); done < <(find "$PB_SECRETS" -type f -name '*.p12' | sort)
  [ "${#p12s[@]}" -eq 1 ] || { _pb_say "pb_apple_signing: expected exactly one .p12 in the secrets, found ${#p12s[@]}"; return 1; }
  p12="${p12s[0]}"
  if [ -n "${P12_PASSWORD:-}" ]; then pw="$P12_PASSWORD"
  elif [ -f "${p12%.p12}.pw" ]; then pw="$(tr -d '\r\n' <"${p12%.p12}.pw")"
  else _pb_say "pb_apple_signing: no password for ${p12##*/} (set P12_PASSWORD in the env file, or add ${p12##*/}.pw beside it, minus .p12)"; return 1; fi

  kc="$PB_WORK/pb-signing.keychain-db"
  kcpw="$(openssl rand -hex 24)"
  : >>"$PB_WORK/.pb-cleanup"
  printf 'keychain %s\n' "$kc" >>"$PB_WORK/.pb-cleanup"
  security create-keychain -p "$kcpw" "$kc" || { _pb_say "pb_apple_signing: could not create the keychain"; return 1; }
  security set-keychain-settings -lut 21600 "$kc"
  security unlock-keychain -p "$kcpw" "$kc" || return 1
  security import "$p12" -P "$pw" -f pkcs12 -k "$kc" -T /usr/bin/codesign -T /usr/bin/security -T /usr/bin/productbuild -T /usr/bin/productsign >/dev/null 2>&1 \
    || { _pb_say "pb_apple_signing: could not import ${p12##*/} (wrong password, or not a PKCS#12 file)"; return 1; }
  security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$kcpw" "$kc" >/dev/null 2>&1 \
    || { _pb_say "pb_apple_signing: set-key-partition-list failed"; return 1; }
  # Search list: ours first, the existing user list (the login keychain) kept.
  while IFS= read -r line; do line="${line#"${line%%[![:space:]]*}"}"; line="${line%\"}"; line="${line#\"}"; [ -n "$line" ] && old+=("$line"); done \
    < <(security list-keychains -d user)
  security list-keychains -d user -s "$kc" ${old[@]+"${old[@]}"} || return 1

  _pb_say "signing identities in the new keychain:"
  security find-identity -p codesigning "$kc" | sed -n 's/^ *[0-9]*) [0-9A-F]* \("[^"]*"\).*/   \1/p'

  dir="$HOME/Library/MobileDevice/Provisioning Profiles"
  mkdir -p "$dir"
  while IFS= read -r prof; do
    plist="$PB_WORK/.pb-profile.plist"
    security cms -D -i "$prof" >"$plist" 2>/dev/null \
      && uuid="$(/usr/libexec/PlistBuddy -c 'Print :UUID' "$plist" 2>/dev/null)" && [ -n "$uuid" ] \
      || { rm -f "$plist"; _pb_say "pb_apple_signing: ${prof##*/} is not a valid provisioning profile"; return 1; }
    name="$(/usr/libexec/PlistBuddy -c 'Print :Name' "$plist" 2>/dev/null)"
    team="$(/usr/libexec/PlistBuddy -c 'Print :TeamIdentifier:0' "$plist" 2>/dev/null)"
    appid="$(/usr/libexec/PlistBuddy -c 'Print :Entitlements:application-identifier' "$plist" 2>/dev/null)"
    rm -f "$plist"
    [[ "$uuid" =~ ^[A-Za-z0-9-]{8,64}$ ]] || { _pb_say "pb_apple_signing: ${prof##*/} has an odd UUID"; return 1; }
    cp "$prof" "$dir/$uuid.mobileprovision" || return 1
    printf 'profile %s\n' "$dir/$uuid.mobileprovision" >>"$PB_WORK/.pb-cleanup"
    _pb_say "profile: name=$name team=$team bundle=${appid#"$team".}"
  done < <(find "$PB_SECRETS" -type f -name '*.mobileprovision' | sort)

  export PB_KEYCHAIN="$kc" PB_KEYCHAIN_PASSWORD="$kcpw"
  return 0
}

# --- Android signing --------------------------------------------------------------------------------------------
# pb_android_signing: a secrets run (PB_SECRETS) with exactly one *.jks or *.keystore, and in the env file (or the
# environment) ANDROID_KEYSTORE_PASSWORD, ANDROID_KEY_ALIAS and ANDROID_KEY_PASSWORD (the key password defaults to the
# keystore's). Checks the keystore opens and the alias exists; exports PB_ANDROID_KEYSTORE (the path) and
# PB_ANDROID_GRADLE_ARGS (the -Pandroid.injected.signing.* arguments the Android Gradle plugin takes; they hold the
# passwords, so never echo them or run a recipe with set -x). Passwords go to keytool/jarsigner/apksigner by
# environment variable, never on a printed command line.
_pb_envfile_get() {  # _pb_envfile_get <KEY>: the value of KEY in $PB_SECRETS/env, empty when absent
  local f="${PB_SECRETS:-}/env" line
  [ -f "$f" ] || return 0
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    case "$line" in "$1="*) printf '%s' "${line#*=}"; return 0 ;; esac
  done <"$f"
}

_pb_nativepath() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi; }

pb_android_signing() {
  [ -n "${PB_SECRETS:-}" ] && [ -d "$PB_SECRETS" ] || { _pb_say "pb_android_signing: not a secrets run (PB_SECRETS is not set)"; return 1; }
  command -v keytool >/dev/null 2>&1 || { _pb_say "pb_android_signing: no keytool on this runner (no JDK on PATH)"; return 1; }
  local ks kss=() f v out
  while IFS= read -r f; do kss+=("$f"); done < <(find "$PB_SECRETS" -type f \( -name '*.jks' -o -name '*.keystore' \) | sort)
  [ "${#kss[@]}" -eq 1 ] || { _pb_say "pb_android_signing: expected exactly one .jks or .keystore in the secrets, found ${#kss[@]}"; return 1; }
  ks="${kss[0]}"
  for v in ANDROID_KEYSTORE_PASSWORD ANDROID_KEY_ALIAS ANDROID_KEY_PASSWORD; do
    [ -n "${!v:-}" ] || export "$v=$(_pb_envfile_get "$v")"
  done
  [ -n "$ANDROID_KEYSTORE_PASSWORD" ] || { _pb_say "pb_android_signing: ANDROID_KEYSTORE_PASSWORD is not set (put it in the env file)"; return 1; }
  [ -n "$ANDROID_KEY_ALIAS" ] || { _pb_say "pb_android_signing: ANDROID_KEY_ALIAS is not set (put it in the env file)"; return 1; }
  [ -n "$ANDROID_KEY_PASSWORD" ] || export ANDROID_KEY_PASSWORD="$ANDROID_KEYSTORE_PASSWORD"
  out="$(keytool -list -keystore "$(_pb_nativepath "$ks")" -storepass:env ANDROID_KEYSTORE_PASSWORD 2>&1)" \
    || { _pb_say "pb_android_signing: could not open ${ks##*/} (wrong ANDROID_KEYSTORE_PASSWORD, or not a keystore)"; return 1; }
  keytool -list -keystore "$(_pb_nativepath "$ks")" -storepass:env ANDROID_KEYSTORE_PASSWORD -alias "$ANDROID_KEY_ALIAS" >/dev/null 2>&1 \
    || { _pb_say "pb_android_signing: alias $ANDROID_KEY_ALIAS is not in ${ks##*/}"; return 1; }
  export PB_ANDROID_KEYSTORE="$ks"
  export PB_ANDROID_GRADLE_ARGS="-Pandroid.injected.signing.store.file=$(_pb_nativepath "$ks") -Pandroid.injected.signing.store.password=$ANDROID_KEYSTORE_PASSWORD -Pandroid.injected.signing.key.alias=$ANDROID_KEY_ALIAS -Pandroid.injected.signing.key.password=$ANDROID_KEY_PASSWORD"
  _pb_say "android signing: ${ks##*/} opens, alias $ANDROID_KEY_ALIAS present"
  return 0
}

_pb_apksigner() {  # the newest apksigner in the SDK's build-tools, on stdout
  local root="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}" f best=""
  [ -n "$root" ] && [ -d "$root/build-tools" ] || return 1
  while IFS= read -r f; do best="$f"; done < <(
    { ls -d "$root"/build-tools/*/apksigner "$root"/build-tools/*/apksigner.bat 2>/dev/null; } | sort -V)
  [ -n "$best" ] && printf '%s' "$best"
}

# pb_android_sign <file.apk|file.aab|file.jar>: signs in place with the keystore from pb_android_signing and verifies.
pb_android_sign() {
  local f="${1:-}" tool
  [ -f "$f" ] || { _pb_say "pb_android_sign: usage: <apk|aab|jar file>"; return 1; }
  [ -n "${PB_ANDROID_KEYSTORE:-}" ] || pb_android_signing || return 1
  local ks; ks="$(_pb_nativepath "$PB_ANDROID_KEYSTORE")"
  case "$f" in
    *.apk)
      tool="$(_pb_apksigner)" || { _pb_say "pb_android_sign: no apksigner under ANDROID_HOME/build-tools on this runner"; return 1; }
      "$tool" sign --ks "$ks" --ks-pass env:ANDROID_KEYSTORE_PASSWORD --ks-key-alias "$ANDROID_KEY_ALIAS" --key-pass env:ANDROID_KEY_PASSWORD "$f" >/dev/null 2>&1 \
        || { _pb_say "pb_android_sign: apksigner could not sign ${f##*/}"; return 1; }
      "$tool" verify "$f" >/dev/null 2>&1 || { _pb_say "pb_android_sign: ${f##*/} does not verify after signing"; return 1; } ;;
    *.aab|*.jar)
      command -v jarsigner >/dev/null 2>&1 || { _pb_say "pb_android_sign: no jarsigner on this runner (no JDK on PATH)"; return 1; }
      jarsigner -keystore "$ks" -storepass:env ANDROID_KEYSTORE_PASSWORD -keypass:env ANDROID_KEY_PASSWORD \
        -sigalg SHA256withRSA -digestalg SHA-256 "$f" "$ANDROID_KEY_ALIAS" >/dev/null 2>&1 \
        || { _pb_say "pb_android_sign: jarsigner could not sign ${f##*/}"; return 1; }
      jarsigner -verify "$f" 2>&1 | grep -q 'jar verified' || { _pb_say "pb_android_sign: ${f##*/} does not verify after signing"; return 1; } ;;
    *) _pb_say "pb_android_sign: ${f##*/} is not an .apk, .aab or .jar"; return 1 ;;
  esac
  _pb_say "android signing: ${f##*/} signed and verified"
  return 0
}
