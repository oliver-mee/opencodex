export PATH="$PATH:$HOME/.bun/bin:$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin"
case "$(uname -s 2>/dev/null)" in Windows*|MSYS*|MINGW*|CYGWIN*) exit 125;; esac
try_ocx() {
  if [ -x "$1" ] && "$1" ${ocx_entry:+"$ocx_entry"} --version >/dev/null 2>&1; then
    executable=$1
    shift
    exec "$executable" ${ocx_entry:+"$ocx_entry"} "$@"
  fi
}
ocx_entry=
served_path_info() {
  stat -c '%u %a' "$1" 2>/dev/null || stat -f '%u %Mp%03Lp' "$1" 2>/dev/null
}
trusted_served_path() (
  case "$1" in /*) ;; *) return 1;; esac
  # A portable shell cannot prove macOS ACL protection from stat/ls output.
  [ "$(uname -s 2>/dev/null)" = Linux ] || return 1
  served_uid=$(id -u 2>/dev/null) || return 1
  case "$served_uid" in ''|*[!0-9]*) return 1;; esac
  original=$1; pending=${1#/}; resolved=/; steps=0; links=0
  # The root is trusted only after the same ownership/mode validation as each directory.
  component=/
  while :; do
    steps=$((steps + 1)); [ "$steps" -le 512 ] || return 1
    info=$(served_path_info "$component") || return 1
    case "$info" in ''|*[!0-9[:blank:]]*) return 1;; esac
    set -- $info
    [ "$#" -eq 2 ] || return 1
    case "$2" in ''|*[!0-7]*) return 1;; esac
    [ "${#2}" -le 4 ] || return 1
    [ "$1" = "$served_uid" ] || [ "$1" = 0 ] || return 1
    if [ -L "$component" ]; then
      links=$((links + 1)); [ "$links" -le 40 ] || return 1
      # Preserve trailing newlines in a link target instead of validating a different path.
      target=$(readlink "$component" 2>/dev/null && printf '.') || return 1
      target=${target%.}
      case "$target" in *'
') target=${target%?};; *) return 1;; esac
      case "$target" in ''|*'
'*) return 1;; esac
      [ -z "$pending" ] || target=$target/$pending
      case "$target" in /*) resolved=/; pending=${target#/};; *) pending=$target;; esac
    elif [ -d "$component" ]; then
      # Group/world write is allowed only on a trusted sticky directory. Its next
      # entry must still be root/account-owned, so another account cannot replace it.
      [ $((0$2 & 0022)) -eq 0 ] || [ $((0$2 & 01000)) -ne 0 ] || return 1
      resolved=$component
    else
      [ -z "$pending" ] && [ -f "$component" ] || return 1
      [ "$1" = "$served_uid" ] && [ $((0$2 & 0022)) -eq 0 ] || return 1
      printf '%s\n' "$original"
      return 0
    fi
    while :; do
      [ -n "$pending" ] || return 1
      name=${pending%%/*}
      case "$pending" in */*) pending=${pending#*/};; *) pending=;; esac
      case "$name" in
        ''|.) continue;;
        ..) resolved=${resolved%/*}; [ -n "$resolved" ] || resolved=/; continue;;
      esac
      component=${resolved%/}/$name
      break
    done
  done
)
served_runtime() {
  # The count below reports wc's status, never dd's: a missing dd or an unreadable file ends here,
  # and a dd that fails anyway counts zero bytes, which is refused like an oversized census.
  [ -f "$1" ] && [ -r "$1" ] && command -v dd >/dev/null 2>&1 || return 1
  served_size=$( { dd if="$1" bs=65537 count=1 2>/dev/null | wc -c; } 2>/dev/null ) || return 1
  [ "$served_size" -gt 0 ] 2>/dev/null && [ "$served_size" -le 65536 ] 2>/dev/null || return 1
  awk '
    { prev = last; last = $0 }
    bad || done { next }
    NR == 1 { if ($0 != "{") bad = 1; next }
    NR == 2 { if ($0 != "  \"runtimes\": [") bad = 1; next }
    NR == 3 { if ($0 != "    {") bad = 1; next }
    inside {
      if ($0 == "      ]" || $0 == "      ],") { inside = 0; closed = 1; next }
      line = $0; sub(/,$/, "", line)
      if (line !~ /^        "\/[^"\\]*"$/ || ++count > 2) { bad = 1; next }
      path[count] = substr(line, 10, length(line) - 10); next
    }
    $0 == "      \"command\": [" { if (closed) bad = 1; else inside = 1; next }
    $0 == "    }" || $0 == "    }," { done = 1 }
    END {
      if (bad || !done || !closed || !count || prev != "  ]" || last != "}") exit 1
      for (i = 1; i <= count; i++) print path[i]
    }
  ' "$1" 2>/dev/null
}
run_ocx_child() {
  for candidate in "$HOME/.local/bin/ocx-child" "$HOME/.cache/opencodex/bin/ocx-child"; do
    try_ocx "$candidate" "$@"
  done
  remaining=$PATH
  while :; do
    directory=${remaining%%:*}
    try_ocx "${directory:-.}/ocx-child" "$@"
    case "$remaining" in *:*) remaining=${remaining#*:};; *) break;; esac
  done
}
if [ -f "${OPENCODEX_HOME:-$HOME/.opencodex}/child/state.json" ]; then
  run_ocx_child "$@"
fi
served_bin= served_entry=
if served=$(served_runtime "${OPENCODEX_HOME:-$HOME/.opencodex}/serving-runtimes.json"); then
  { IFS= read -r served_bin; IFS= read -r served_entry; } <<OCX_SERVED
$served
OCX_SERVED
  served_bin=$(trusted_served_path "$served_bin") || served_bin=
  if [ -z "$served_bin" ]; then
    :
  elif [ -z "$served_entry" ]; then
    try_ocx "$served_bin" "$@"
  elif served_entry=$(trusted_served_path "$served_entry"); then
    ocx_entry=$served_entry
    try_ocx "$served_bin" "$@"
    ocx_entry=
  fi
fi
for candidate in "$HOME/.opencodex-desktop/bin/ocx" "/Applications/OpenCodex.app/Contents/MacOS/ocx" "/usr/bin/ocx"; do
  try_ocx "$candidate" "$@"
done
remaining=$PATH
while :; do
  directory=${remaining%%:*}
  try_ocx "${directory:-.}/ocx" "$@"
  case "$remaining" in *:*) remaining=${remaining#*:};; *) break;; esac
done
run_ocx_child "$@"
exit 127