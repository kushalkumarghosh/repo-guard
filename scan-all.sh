#!/usr/bin/env bash
# Deep scan v3 - READ-ONLY.
# Scans the CURRENT code (the tip of every branch) of every repo the token can see,
# public and private. It never installs, builds or runs repo code and changes nothing
# on GitHub. Output is a list of findings to review and fix.
# Env: GH_TOKEN (required).
set -u
: "${GH_TOKEN:?GH_TOKEN must be set}"
WORK=/tmp/scan; mkdir -p "$WORK"; cd "$WORK" || exit 1

api() { curl -fsSL -H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2022-11-28" \
             -H "Authorization: Bearer $GH_TOKEN" -H "User-Agent: repo-scan" "$1"; }
B64=$(printf 'x-access-token:%s' "$GH_TOKEN" | base64 | tr -d '\n')
GA=(-c "http.extraHeader=Authorization: Basic $B64")

ME=$(api https://api.github.com/user | jq -r '.login') || { echo "ERROR: token rejected"; exit 1; }

repos=(); page=1
while :; do
  json=$(api "https://api.github.com/user/repos?affiliation=owner&visibility=all&per_page=100&page=$page") \
    || { echo "ERROR: repo listing failed"; exit 1; }
  n=$(jq length <<<"$json"); [ "$n" -eq 0 ] && break
  while IFS= read -r l; do repos+=("$l"); done < <(jq -r '.[] | [.full_name, (if .private then "private" else "public" end), (.fork|tostring), (.archived|tostring), .default_branch] | @tsv' <<<"$json" | grep -v -E "^kushalkumarghosh/repo-guard	")
  [ "$n" -lt 100 ] && break; page=$((page+1))
done

# ---------- patterns ----------
PAD='[[:blank:]]{100,}[^[:blank:]]'                      # code hidden after long tabs/spaces
LONG='.{250}.{250}.{250}.{250}.{250}.{250}'              # a line of 1500+ chars
SAPI='child_process|new Function\(|(^|[^a-zA-Z_.$])eval\(|String\.fromCharCode|atob\(|Buffer\.from\([^)]*base64|https?://[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|node -e|(curl|wget)[^|]*\|[[:blank:]]*(ba)?sh|Invoke-Expression|-EncodedCommand|certutil|mshta|1rpc\.io|drpc\.org|publicnode\.com|blastapi\.io|blockscout\.com|infura\.io|api\.telegram\.org|discord(app)?\.com/api/webhooks'
PYAPI='exec\(|__import__\(|b64decode|marshal\.loads|socket\.socket|subprocess'
IOC=(-e 'splitLane' -e 'var NX,SX' -e '}(global,require)})()' -e 'x-payload-b64' -e '0x1eEf0849EDa15d87f64e51C73C8442Cf3c8bCEF3'
     -e 'q4FZkxX{!h,Sr3=@' -e 'y-p_>d$0B&@^1aQk' -e 'temp_auto_push' -e 'temp_interactive_push' -e 'branch_structure.json'
     -e 'fa-solid.lkf' -e 'fa-solid-700.fml' -e 'node api.js' -e 'node ./api.js' -e 'node init' -e 'node initiate' -e 'getAddressTransactions' -e 'eth_getTransactionByHash' -e 'ethplorer' -e '0x87eeaf7a915e82e91c206a8d27621ae8f63eb1da' -e 'import utils.session' -e 'import utils.transport')
CODE=('*.js' '*.mjs' '*.cjs' '*.jsx' '*.ts' '*.tsx' '*.vue' '*.svelte' '*.json' '*.sh' '*.bat' '*.cmd' '*.ps1' '*.php' '*.html' '*.htm' '*.yml' '*.yaml' 'init' '*/init')
EXCL=(':(exclude,glob)**/node_modules/**' ':(exclude)*.min.js' ':(exclude)*.min.css' ':(exclude)*.map'
      ':(exclude)*package-lock.json' ':(exclude)*yarn.lock' ':(exclude)*pnpm-lock.yaml' ':(exclude)*.md' ':(exclude)*.txt')
TEXT_EXT=' js mjs cjs jsx ts tsx vue svelte astro json jsonc json5 md mdx txt rst css scss sass less styl html htm xml yml yaml toml ini cfg conf env example sample lock py ipynb java kt kts c h cpp hpp cc cs go rs rb php sh bash zsh bat cmd ps1 sql csv tsv map graphql gql prisma swift dart gradle properties pug ejs hbs handlebars njk twig liquid r m pl gitignore gitattributes gitkeep npmrc nvmrc yarnrc prettierrc prettierignore eslintrc eslintignore babelrc editorconfig browserslistrc stylelintrc dockerignore vercelignore env local development production test ignore keep http rest '
NOEXT_OK=' LICENSE LICENCE Dockerfile Makefile Procfile CNAME README AUTHORS CHANGELOG CODEOWNERS Gemfile Rakefile Jenkinsfile Vagrantfile _redirects _headers '

strip() { sed "s|^$1:||"; }
oneline() { head -"${1:-8}" | tr '\n' ' '; }
hexh() { git cat-file blob "$1" 2>/dev/null | head -c "$2" | od -An -tx1 | tr -d ' \n'; }
hext() { git cat-file blob "$1" 2>/dev/null | tail -c "$2" | od -An -tx1 | tr -d ' \n'; }

settings_check() {
  local r=$1 j
  if j=$(api "https://api.github.com/repos/$r/hooks" 2>/dev/null); then
    jq -r '.[] | "    [WEBHOOK] \(.config.url // "?") events=\(.events|join(",")) active=\(.active)"' <<<"$j"
  else echo "    (webhooks: not readable with this token)"; fi
  if j=$(api "https://api.github.com/repos/$r/keys" 2>/dev/null); then
    jq -r '.[] | "    [DEPLOY KEY] \(.title) read_only=\(.read_only) added=\(.created_at)"' <<<"$j"
  else echo "    (deploy keys: not readable with this token)"; fi
  if j=$(api "https://api.github.com/repos/$r/collaborators?affiliation=direct&per_page=100" 2>/dev/null); then
    jq -r --arg me "$ME" '.[] | select(.login != $me) | "    [COLLABORATOR] \(.login) admin=\(.permissions.admin) push=\(.permissions.push)"' <<<"$j"
  else echo "    (collaborators: not readable with this token)"; fi
  if j=$(api "https://api.github.com/repos/$r/invitations" 2>/dev/null); then
    jq -r '.[] | "    [PENDING INVITE] \(.invitee.login // "?") perms=\(.permissions)"' <<<"$j"
  fi
  if j=$(api "https://api.github.com/repos/$r/rulesets" 2>/dev/null); then
    echo "    rulesets on repo: $(jq length <<<"$j")"
  fi
}

# Prints "[CATEGORY] detail" lines for a commit's full file tree. Nothing printed = clean.
deep_check() {
  local r=$1 out p pj f meta mode type bsha size path base ext h t
  # --- text content ---
  out=$(git grep -I -l -E "$PAD" "$r" -- . "${EXCL[@]}" 2>/dev/null | strip "$r" | oneline)
  [ -n "$out" ] && echo "[HIDDEN-CODE] code after long blank padding: $out"
  out=$(git grep -I -l -E '_0x[0-9a-f]{4,}' "$r" -- . "${EXCL[@]}" 2>/dev/null | strip "$r" | oneline)
  [ -n "$out" ] && echo "[OBFUSCATED] _0x-style obfuscated code: $out"
  out=$(git grep -l -i -F "${IOC[@]}" "$r" -- . ':(exclude,glob)**/node_modules/**' 2>/dev/null | strip "$r" | oneline)
  [ -n "$out" ] && echo "[KNOWN-IOC] known malware strings in: $out"
  out=$(git grep -I -l -E "$LONG" "$r" -- "${CODE[@]}" '*.css' "${EXCL[@]}" 2>/dev/null | strip "$r" | oneline)
  [ -n "$out" ] && echo "[LONG-LINE] lines over 1500 chars (minified/bundled or hidden code - review): $out"
  git grep -I -n -E "$SAPI" "$r" -- "${CODE[@]}" "${EXCL[@]}" 2>/dev/null | strip "$r" | cut -c1-200 | head -12 \
    | sed 's/^/[SUSPICIOUS-API] /'
  git grep -I -n -E "$PYAPI" "$r" -- '*.py' ':(exclude,glob)**/node_modules/**' 2>/dev/null | strip "$r" | cut -c1-200 | head -8 \
    | sed 's/^/[PYTHON-API] /'

  # --- package.json scripts and dependencies ---
  while IFS= read -r p; do
    pj=$(git show "$r:$p" 2>/dev/null)
    if ! jq -e . >/dev/null 2>&1 <<<"$pj"; then echo "[PACKAGE] $p is not valid JSON (review by hand)"; continue; fi
    jq -r --arg p "$p" '
      (.scripts // {}) | to_entries[] |
      select( (.key|test("^(pre|post)?(install|prepare|prepublish|prepublishOnly)$|^pre(start|dev|build|test|serve)$"))
           or (.value|test("node\\s+[^\\s]+\\s*(&&|;|\\|\\|)"))
           or (.value|test("node\\s+[^\\s]*(public|assets|fonts|images|img|static|init|api\\.js)"))
           or (.value|test("curl|wget|powershell|Invoke-|base64|eval|node\\s+-e|\\bsh\\s+-c")) ) |
      "[SCRIPT] \($p): \"\(.key)\": \"\(.value)\""' <<<"$pj"
    jq -r --arg p "$p" '[.dependencies, .devDependencies, .optionalDependencies, .peerDependencies] | map(. // {}) | add
      | to_entries[] | select(.value|tostring|test("^(git|github:|gitlab:|bitbucket:|https?:|file:|link:)|^[^@/^~<>=*][^/ ]*/[^/ ]+$"))
      | "[DEPENDENCY] \($p): \(.key) -> \(.value)"' <<<"$pj"
  done < <(git ls-tree -r --name-only "$r" | grep -E '(^|/)package\.json$' | grep -v -E '(^|/)node_modules/')

  out=$( { git grep -h -o -E '"resolved": "[^"]+"' "$r" -- '*package-lock.json' 2>/dev/null
           git grep -h -o -E 'resolved "[^"]+"' "$r" -- '*yarn.lock' 2>/dev/null; } \
         | grep -v -E 'https://registry\.(npmjs\.org|yarnpkg\.com)/' | sort -u | oneline 5)
  [ -n "$out" ] && echo "[LOCKFILE] packages from non-npm sources: $out"

  # --- editor / hook / CI config ---
  while IFS= read -r f; do
    case "$f" in
      *.vscode/*)
        if git show "$r:$f" | grep -q -E 'folderOpen|runOn|hideOnStartup|"tasks"|"command"|"program"'; then
          echo "[AUTO-RUN] $f has tasks/commands/terminal settings: $(git show "$r:$f" | grep -E 'folderOpen|runOn|hideOnStartup|"command"|"program"' | sed 's/^[[:blank:]]*//' | cut -c1-120 | oneline 4)"
        fi ;;
      *.husky/*|*.githooks/*) echo "[GIT-HOOK] $f: $(git show "$r:$f" | grep -v -E '^#|^[[:blank:]]*$' | cut -c1-120 | oneline 3)" ;;
      *.devcontainer/*) echo "[REVIEW] $f (dev container commands run automatically)" ;;
      *.github/workflows/*)
        if git show "$r:$f" | grep -q -i -E 'curl|wget|base64|node -e|secrets\.|pull_request_target|workflow_run'; then
          echo "[WORKFLOW] $f uses network/secrets/privileged triggers - review"
        else echo "[REVIEW] workflow $f"; fi ;;
      *.npmrc|*.yarnrc|*.yarnrc.yml) echo "[PKG-CONFIG] $f: $(git show "$r:$f" | grep -v '^#' | cut -c1-120 | oneline 4)" ;;
      *.gitmodules) echo "[SUBMODULES] $(git show "$r:$f" | grep url | oneline 4)" ;;
    esac
  done < <(git ls-tree -r --name-only "$r" | grep -v -E '(^|/)node_modules/' \
           | grep -E '(^|/)(\.vscode/|\.husky/|\.githooks/|\.devcontainer/|\.github/workflows/|\.npmrc$|\.yarnrc|\.gitmodules$)')

  # --- every file: type, magic bytes, appended data, scripts inside binaries ---
  f=$(git ls-tree -r --name-only "$r" | grep -c -E '(^|/)node_modules/')
  [ "$f" -gt 0 ] && echo "[NODE_MODULES] $f committed files under node_modules (should be deleted from the repo)"
  while IFS=$'\t' read -r meta path; do
    read -r mode type bsha size <<<"$meta"
    case "$path" in */node_modules/*|node_modules/*) continue ;; esac
    [ "$mode" = 120000 ] && { echo "[SYMLINK] $path -> $(git cat-file blob "$bsha")"; continue; }
    [ "$type" = commit ] && { echo "[SUBMODULE] $path"; continue; }
    base=${path##*/}
    [ "$base" = init ] && echo "[SUSPECT-FILE] $path (file named 'init')"
    if [[ "$base" == *.* ]]; then ext=$(tr 'A-Z' 'a-z' <<<"${base##*.}"); else ext=""; fi
    h=""; t=""; bad=""
    case "$ext" in
      png)  h=$(hexh "$bsha" 8); t=$(hext "$bsha" 8)
            [ "$h" != 89504e470d0a1a0a ] && bad="not a real PNG"
            [ -z "$bad" ] && [ "$t" != 49454e44ae426082 ] && bad="extra data after PNG end" ;;
      jpg|jpeg) h=$(hexh "$bsha" 3); t=$(hext "$bsha" 2)
            [ "$h" != ffd8ff ] && bad="not a real JPEG"
            [ -z "$bad" ] && [ "$t" != ffd9 ] && bad="data after JPEG end (verify)" ;;
      gif)  h=$(hexh "$bsha" 6); t=$(hext "$bsha" 1)
            [[ "$h" != 474946383761 && "$h" != 474946383961 ]] && bad="not a real GIF"
            [ -z "$bad" ] && [ "$t" != 3b ] && bad="data after GIF end" ;;
      webp) h=$(hexh "$bsha" 12)
            if [[ "${h:0:8}" != 52494646 || "${h:16:8}" != 57454250 ]]; then bad="not a real WebP"
            else rs=$(git cat-file blob "$bsha" | head -c 8 | tail -c 4 | od -An -tu4 | tr -d ' ')
                 [ $((rs+8)) -ne "$size" ] && bad="WebP size mismatch (appended data)"; fi ;;
      ico)  h=$(hexh "$bsha" 4); [ "$h" != 00000100 ] && bad="not a real ICO" ;;
      bmp)  h=$(hexh "$bsha" 2); [ "$h" != 424d ] && bad="not a real BMP" ;;
      woff) h=$(hexh "$bsha" 4); [ "$h" != 774f4646 ] && bad="not a real WOFF" ;;
      woff2) h=$(hexh "$bsha" 4); [ "$h" != 774f4632 ] && bad="not a real WOFF2" ;;
      ttf)  h=$(hexh "$bsha" 4); [[ "$h" != 00010000 && "$h" != 74727565 ]] && bad="not a real TTF" ;;
      otf)  h=$(hexh "$bsha" 4); [ "$h" != 4f54544f ] && bad="not a real OTF" ;;
      pdf)  h=$(hexh "$bsha" 4); [ "$h" != 25504446 ] && bad="not a real PDF" ;;
      mp4|mov|m4v) h=$(hexh "$bsha" 8); [ "${h:8:8}" != 66747970 ] && bad="not a real MP4/MOV" ;;
      mp3)  h=$(hexh "$bsha" 3); [[ "$h" != 494433 && "${h:0:2}" != ff ]] && bad="not a real MP3" ;;
      eot|avif|heic|webm|wav|ogg|psd|ai|fig|sketch|xcf) : ;;
      svg)  git cat-file blob "$bsha" | grep -q -i -E '<script|onload=|onerror=|javascript:|<foreignObject|xlink:href="data:' \
              && echo "[SVG-SCRIPT] $path contains script/event handlers" ; continue ;;
      zip|rar|7z|tar|gz|tgz) echo "[ARCHIVE] $path ($size bytes) - review contents" ; continue ;;
      exe|dll|scr|msi|com|jar|apk|dmg|so|dylib|bin|node|vbs|vbe|wsf|hta|lnk|pyc) echo "[EXECUTABLE] $path ($size bytes)" ; continue ;;
      "") [[ "$NOEXT_OK" == *" $base "* || "$base" == .* ]] || echo "[UNKNOWN-FILE] $path ($size bytes, no extension)" ; continue ;;
      *)  [[ "$TEXT_EXT" == *" $ext "* ]] || echo "[UNKNOWN-FILE] $path ($size bytes, .$ext)" ; continue ;;
    esac
    [ -n "$bad" ] && echo "[FAKE-OR-MODIFIED-ASSET] $path: $bad"
    git cat-file blob "$bsha" | grep -a -q -E 'child_process|require\(|_0x[0-9a-f]{4}|eval\(|module\.exports|new Function' \
      && echo "[SCRIPT-IN-BINARY] $path contains JavaScript"
  done < <(git ls-tree -r -l "$r")
}

echo "Deep scan v3  |  account: $ME  |  $(date -u '+%Y-%m-%d %H:%M UTC')"
echo "Repos found: ${#repos[@]} (public + private)"
echo

declare -A cache
dirty=(); clean=()
for entry in "${repos[@]}"; do
  IFS=$'\t' read -r name vis fork arch defb <<<"$entry"
  flags="$vis"; [ "$fork" = true ] && flags+=", fork"; [ "$arch" = true ] && flags+=", archived"
  echo "=================================================================="
  echo "## $name  ($flags, default: $defb)"
  settings_check "$name"
  dir="$WORK/${name//\//__}.git"
  if ! git "${GA[@]}" clone -q --bare "https://github.com/$name.git" "$dir" 2>/dev/null; then
    echo "  CLONE FAILED"; dirty+=("$name (clone failed)"); continue
  fi
  cd "$dir" || continue
  if [ -z "$(git for-each-ref refs/heads)" ]; then echo "  (empty repo)"; cd "$WORK"; rm -rf "$dir"; clean+=("$name"); continue; fi
  repo_bad=0
  while read -r sha ref; do
    b=${ref#refs/heads/}
    if [ -n "${cache[$sha]+x}" ]; then res=${cache[$sha]}; else res=$(deep_check "$sha"); cache[$sha]=$res; fi
    if [ -z "$res" ]; then echo "  CLEAN   $b (${sha:0:7})"
    else repo_bad=1; echo "  ISSUES  $b (${sha:0:7})"; sed 's/^/      /' <<<"$res"; fi
  done < <(git for-each-ref --format='%(objectname) %(refname)' refs/heads)
  if [ "$repo_bad" -eq 1 ]; then dirty+=("$name"); else clean+=("$name"); fi
  cd "$WORK" && rm -rf "$dir"
done

echo
echo "=================================================================="
echo "SUMMARY: ${#repos[@]} repos | ${#dirty[@]} with findings | ${#clean[@]} clean"
echo "With findings:"; for r in "${dirty[@]}"; do echo "  - $r"; done
echo "Clean:";         for r in "${clean[@]}"; do echo "  - $r"; done
