#!/usr/bin/bash
# P5c.15d: isolated graphical interrupted-journal recovery qualification.
set -euo pipefail
umask 077
root="${PA_TEST_LOG_DIR:?run via run.sh}"
suite="$(cd -- "$(dirname -- "$0")" && pwd -P)"
if [[ ${1:-} == --qualify-recovery && $# == 1 ]]; then
  log=$(mktemp "$root/security-p5c15d-recovery.XXXXXXXX.log")
  result=0
  set +e
  /usr/bin/bash "$0" --internal-recovery 2>&1 | tee "$log"
  codes=("${PIPESTATUS[@]}")
  set -e
  result=${codes[0]}
  if [[ $result == 0 && ${codes[1]} != 0 ]]; then result=${codes[1]}; fi
  printf '\nFull log: %s\nExit status: %s\n' "$log" "$result"
  exit "$result"
fi
[[ ${1:-} == --internal-recovery && $# == 1 ]] || { echo 'Usage: --qualify-recovery authorizes a fresh disposable synthetic test; three staged graphical recovery tests.'; exit 2; }
cd "${PA_TEST_SOURCE:?}"
running=$(flatpak ps --columns=application)
if [[ $running == *io.github.kudokudo1.PostApolloBrowser.PortalProbe.* || $running == *io.github.kudokudo1.PostApolloBrowser.Security* ]]; then
  echo 'STOP: a previous disposable portal probe is still running; no changes made'
  printf '%s\n' "$running"; exit 1
fi
app="${PA_TEST_APP:?}"
sdk=$(flatpak info --show-location org.gnome.Sdk/x86_64/51)
flatpak info org.gnome.Platform/x86_64/51 >/dev/null
[[ -x "$app/files/bin/epiphany" && -d "$sdk/files" && ! -L "$app" ]] || { echo 'FAIL: candidate or SDK missing'; exit 1; }
work=$(mktemp -d /tmp/pa-p5c15c5-browser.XXXXXXXX)
id="io.github.kudokudo1.PostApolloBrowser.Security"
ref="app/$id/x86_64/master"
owned=0
installed_commit=
cleanup() {
  local rc=$?
  trap - EXIT
  if [[ $owned == 1 ]]; then
    if flatpak info --user "$ref" >/dev/null 2>&1; then
      if [[ -z $installed_commit || $(flatpak info --user --show-commit "$ref") != "$installed_commit" ]]; then
        echo "FAIL: installed commit changed or unknown; refusing automatic deletion: $ref"; rc=1
      else
        local running attempt
        for attempt in {1..40}; do
          running=$(flatpak ps --columns=instance,application) || { rc=1; break; }
          local instances
          instances=$(printf '%s\n' "$running" | awk -v id="$id" '$2 == id {print $1}')
          [[ -n $instances ]] || break
          if (( attempt <= 20 )); then sleep 0.25; continue; fi
          while IFS= read -r instance; do
            [[ -n $instance ]] && flatpak kill "$instance" || true
          done <<< "$instances"
          sleep 0.25
        done
        running=$(flatpak ps --columns=application) || running="$id"
        if [[ $running == *"$id"* ]]; then
          echo 'FAIL: owned probe still running; leaving its data and installation untouched'; rc=1
        elif flatpak uninstall --user --noninteractive --delete-data -y "$ref"; then
        echo 'PASS: temporary Flatpak uninstall and data removal requested'
      else
        echo "FAIL: temporary app cleanup failed: $ref"; rc=1
        fi
      fi
    fi
    if [[ -e "$HOME/.var/app/$id" || -L "$HOME/.var/app/$id" ]]; then
      echo "REVIEW: temporary app data remains: $HOME/.var/app/$id"; rc=1
    fi
  fi
  rm -rf -- "$work"
  echo 'NOTE: the host Secret portal may retain the temporary app-specific encryption key.'
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
check_identity_unused() {
  local apps running user_override system_override
  apps=$(flatpak list --app --columns=application)
  running=$(flatpak ps --columns=application)
  user_override=$(flatpak override --user --show "$id")
  system_override=$(flatpak override --system --show "$id")
  if [[ $apps == *"$id"* || $running == *"$id"* || -e "$HOME/.var/app/$id" || -L "$HOME/.var/app/$id" || -n $user_override || -n $system_override ]]; then
    echo 'FAIL: Security identity has an installation, running instance, data or app-specific override; refusing test'
    exit 1
  fi
  echo 'PASS: compiled Security identity unused; no existing app data or app-specific override'
}
check_identity_unused
printf 'Temporary test using compiled identity: %s\n' "$id"
python3 - "$app" "$work" <<'PYCODE'
import configparser, pathlib, sys, hashlib
app,work=map(pathlib.Path,sys.argv[1:])
c=configparser.ConfigParser(interpolation=None)
assert c.read(app/'metadata') and c['Application']['name']=='io.github.kudokudo1.PostApolloBrowser.Security'
assert c['Context'].get('shared','').strip(';')=='ipc' and not c['Context'].get('filesystems','').strip(';')
assert not c.has_section('Session Bus Policy') and not c.has_section('System Bus Policy')
assert set(c['Context'].get('sockets','').strip(';').split(';'))=={'fallback-x11','pulseaudio','wayland'}
assert c['Context'].get('devices','').strip(';')=='dri'
import os, subprocess
assert subprocess.check_output(['git','rev-parse','HEAD']).decode().strip()==os.environ['PA_TEST_HEAD'], 'checkout changed'
for p in pathlib.Path('lib/sync').glob('*.h'):
 assert p.is_file() and not p.is_symlink() and p.read_bytes()==subprocess.check_output(['git','show','HEAD:'+str(p)]), 'header changed: '+str(p)
 (work/p.name).write_bytes(p.read_bytes())
for filename,key in [('files/lib/epiphany/libephysync.so','PA_TEST_LIBRARY_SHA'),('files/bin/epiphany','PA_TEST_BROWSER_SHA')]:
 p=app/filename; receipt=os.environ[key]
 assert p.is_file() and not p.is_symlink() and hashlib.sha256(p.read_bytes()).hexdigest()==receipt, 'candidate binary mismatch: '+filename
 print('PASS: verified candidate binary SHA256:',filename,receipt)

PYCODE
install -m 600 "$suite/recovery-test-pa-bitwarden-current-write.c" "$work/test-pa-bitwarden-current-write.c"
install -m 600 "$suite/recovery-portal-main.c" "$work/portal-main.c"
# Compile only the independent readback probe; the browser is not recompiled.
timeout 120 bwrap --unshare-all --die-with-parent --new-session \
  --ro-bind "$sdk/files" /usr --ro-bind "$app/files" /app --ro-bind /etc /etc \
  --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  --proc /proc --dev /dev --tmpfs /tmp --tmpfs /run --tmpfs /home \
  --bind "$work" /lab --chdir /lab --clearenv --setenv PATH /usr/bin \
  --setenv LD_LIBRARY_PATH /app/lib/epiphany:/app/lib:/usr/lib/x86_64-linux-gnu \
  /usr/bin/bash -ec '
    test "$(pkg-config --modversion libsecret-1)" = 0.21.8.2
    cc -std=gnu23 -O2 -Wall -Wextra -Werror portal-main.c -I. $(pkg-config --cflags --libs gio-2.0 gio-unix-2.0 libsecret-1 javascriptcoregtk-6.0) -L/app/lib/epiphany -lephysync -o portal-test
    deps=$(ldd ./portal-test); [[ $deps =~ (^|[[:space:]])libephysync[.]so[[:blank:]]+=\>[[:blank:]]+/app/lib/epiphany/libephysync[.]so([[:blank:]]|$) ]] || { echo "FAIL: wrong library"; exit 1; }
    echo "PASS: portal probe links against rebuilt library"
  '
# Copy candidate files to a separate staging directory; never modify the original.
mkdir -p "$work/stage"
cp -a --reflink=auto -- "$app/files" "$work/stage/files"
install -m 755 "$work/portal-test" "$work/stage/files/bin/pa-portal-test"
cmp -- "$app/files/bin/epiphany" "$work/stage/files/bin/epiphany"
echo 'PASS: exact candidate browser executable staged' 
python3 - "$app/metadata" "$work/stage/metadata" "$id" "$app" <<'PYCODE'
import configparser,sys,pathlib,hashlib
src,out,identity,app=sys.argv[1:]
c=configparser.ConfigParser(interpolation=None)
c.optionxform=str
assert c.read(src)
a=c['Application']
assert a['runtime']=='org.gnome.Platform/x86_64/51'
assert a['sdk']=='org.gnome.Sdk/x86_64/51'
# New minimal metadata, deliberately no network, device, filesystem or D-Bus grants.
m=configparser.ConfigParser(interpolation=None)
m.optionxform=str
m['Application']={'name':identity,'runtime':a['runtime'],'sdk':a['sdk'],'command':'pa-portal-run'}
m['Context']={'sockets':'wayland;'}
with open(out,'w') as f:m.write(f,space_around_delimiters=False)
p=pathlib.Path(out).parent/'files/lib/epiphany/libephysync.so'
receipt=__import__('os').environ['PA_TEST_LIBRARY_SHA']
assert len(receipt)==64 and all(c in '0123456789abcdef' for c in receipt)
assert hashlib.sha256(p.read_bytes()).hexdigest()==receipt
print('PASS: staged exact candidate library and Wayland-only temporary app metadata')
PYCODE
# Wrapper is fixed to the original compiled Security identity and verifies runtime linkage.
{
  printf '#!/usr/bin/bash\nset -euo pipefail\nexport PA_PORTAL_PROBE_ID=%q\n' "$id"
  tee /dev/null <<'RUNNER'
export LD_LIBRARY_PATH=/app/lib/epiphany:/app/lib:/usr/lib/x86_64-linux-gnu
export GDK_BACKEND=wayland
export GSK_RENDERER=cairo
export GSETTINGS_BACKEND=memory
export GSETTINGS_SCHEMA_DIR=/app/share/glib-2.0/schemas
ulimit -c 0
deps=$(ldd /app/bin/pa-portal-test)
[[ $deps =~ (^|[[:space:]])libephysync[.]so[[:blank:]]+=\>[[:blank:]]+/app/lib/epiphany/libephysync[.]so([[:blank:]]|$) ]] || { echo 'FAIL: wrong runtime library'; exit 1; }
case "${1:-}" in
  seed|fresh|gui-prepared|gui-commit|gui-malformed|gui-read-prepared|gui-read-commit|gui-read-malformed) exec /app/bin/pa-portal-test "$1" ;;
  browser)
    test -n "${XDG_DATA_HOME:-}"
    profile=$(mktemp -d "$XDG_DATA_HOME/pa-embedding-profile.XXXXXXXX")
    exec /app/bin/epiphany --profile="$profile" about:blank ;;
  *) echo 'FAIL: unsupported test mode'; exit 2 ;;
esac
RUNNER
} > "$work/stage/files/bin/pa-portal-run"
chmod 755 "$work/stage/files/bin/pa-portal-run"
printf '\n=== TEMPORARY PORTAL APP FINALIZE ===\n'
# Finalize only the disposable staging tree; do not export browser launchers.
flatpak build-finish --no-exports --no-inherit-permissions --socket=wayland --command=pa-portal-run "$work/stage"
python3 - "$work/stage" "$id" "$app" <<'PYCODE'
import configparser, hashlib, pathlib, sys
stage=pathlib.Path(sys.argv[1]); identity=sys.argv[2]; app=sys.argv[3]
c=configparser.ConfigParser(interpolation=None)
assert c.read(stage/'metadata'), 'finalized metadata missing'
assert dict(c['Application'])=={'name':identity,'runtime':'org.gnome.Platform/x86_64/51','sdk':'org.gnome.Sdk/x86_64/51','command':'pa-portal-run'}, 'finalized identity or command differs'
assert dict(c['Context'])=={'sockets':'wayland;'}, 'unexpected graphical permissions'
assert all(not dict(c[section]) for section in c.sections() if section not in ('Application','Context')), 'unexpected finalized metadata or permissions'
export=stage/'export'
assert export.is_dir() and not export.is_symlink(), 'build not finalized'
assert not any(p.is_file() or p.is_symlink() for p in export.rglob('*')), 'unexpected app exports'
p=stage/'files/lib/epiphany/libephysync.so'
receipt=__import__('os').environ['PA_TEST_LIBRARY_SHA']
assert len(receipt)==64 and all(c in '0123456789abcdef' for c in receipt)
assert hashlib.sha256(p.read_bytes()).hexdigest()==receipt, 'finalized library differs'
assert hashlib.sha256((stage/'files/bin/epiphany').read_bytes()).hexdigest()==__import__('os').environ['PA_TEST_BROWSER_SHA'],'finalized browser differs'
print('PASS: finalized temporary app; only Wayland permission; no desktop exports; candidate library and browser unchanged')
PYCODE
printf '\n=== TEMPORARY PORTAL APP INSTALL ===\n'
flatpak build-export --arch=x86_64 "$work/repo" "$work/stage" master
check_identity_unused
if ! flatpak install --user --noninteractive --no-deps -y "$work/repo" "$ref"; then
  echo 'REVIEW: installation failed; inspect any partial install manually; no automatic deletion'
  exit 1
fi
owned=1
installed_commit=$(flatpak info --user --show-commit "$ref")
[[ $installed_commit =~ ^[0-9a-f]{64}$ ]] || { echo 'FAIL: installed commit unavailable'; exit 1; }
echo "PASS: temporary installed commit $installed_commit"
for phase in seed fresh; do
  printf '\n=== AUTOMATED LISTING DIAGNOSTIC / %s ===\n' "$phase"
  timeout --kill-after=5s 120s flatpak run --user --arch=x86_64 --branch=master "$id" "$phase"
  for attempt in {1..80}; do
    running=$(flatpak ps --columns=application)
    [[ $running != *"$id"* ]] && break
    sleep 0.25
  done
  [[ $(flatpak ps --columns=application) != *"$id"* ]] || { echo 'FAIL: previous diagnostic still running; refusing next phase'; exit 1; }
done
echo 'PASS: synthetic seed and independent query phases completed'
wait_browser_exit() {
  local attempt
  for attempt in {1..80}; do
    [[ $(flatpak ps --columns=application) != *"$id"* ]] && return 0
    sleep 0.25
  done
  echo 'FAIL: previous instance still running; refusing next phase'; return 1
}
for state in prepared commit malformed; do
  printf '\n=== STAGE GRAPHICAL RECOVERY / %s ===\n' "$state"
  timeout --kill-after=5s 120s flatpak run --user --arch=x86_64 --branch=master "$id" "gui-$state"
  wait_browser_exit
  printf '\n=== GRAPHICAL RECOVERY / %s ===\n' "$state"
  case "$state" in
    prepared) echo 'Open Passwords -> Logins. Expect example.invalid / fixture and complete.invalid / fixture. Close the browser normally. Do not edit anything.' ;;
    commit) echo 'Open Passwords -> Logins. Expect example.invalid / fixture-renamed and complete.invalid / fixture. Close the browser normally. Do not edit anything.' ;;
    malformed) echo 'Open Passwords -> Logins. Expect Login recovery required, with no No Passwords Found page and no loaded credential rows. Close the browser normally. Do not edit anything.' ;;
  esac
  trace="$work/gui-$state.log"
  timeout --kill-after=5s 900s flatpak run --user --arch=x86_64 --branch=master "$id" browser 2>&1 | tee "$trace"
  wait_browser_exit
  python3 -I - "$trace" "$state" <<'PYCODE'
import pathlib,sys
lines=pathlib.Path(sys.argv[1]).read_text().splitlines()
state=sys.argv[2]
assert 'PA-LOGINS: refresh requested' in lines, 'Passwords not opened'
if state=='malformed':
 assert 'PA-LOGINS: recovery=refused' in lines, 'malformed journal refusal missing'
 assert 'PA-LOGINS: presentation=recovery-blocked data_visible=0 status_visible=1 workspace_sensitive=0' in lines, 'blocked presentation not confirmed'
 assert not any(l.startswith('PA-LOGINS: presentation=list ') for l in lines), 'malformed journal exposed normal list'
 assert not any(l.startswith('PA-LOGINS: returned=') or l=='PA-LOGINS: recovery=acknowledged' for l in lines), 'malformed journal permitted listing or recovery'
else:
 assert 'PA-LOGINS: recovery=acknowledged' in lines, 'graphical recovery acknowledgement missing'
 assert any(l.startswith('PA-LOGINS: returned=2 rows=2 ') for l in lines), 'two graphical rows not reported'
 assert 'PA-LOGINS: recovery=refused' not in lines, 'unexpected recovery refusal'
 assert 'PA-LOGINS: presentation=list data_visible=1 workspace_sensitive=1' in lines, 'normal list presentation not confirmed'
assert not any(l.startswith('PA-LOGINS: edit=') for l in lines), 'unexpected manual edit'
print('PASS: graphical recovery trace verified:',state)
PYCODE
  timeout --kill-after=5s 120s flatpak run --user --arch=x86_64 --branch=master "$id" "gui-read-$state"
  wait_browser_exit
done
echo 'PASS: all three graphical recovery phases qualified independently'
echo 'REVIEW: controlled interruption fixtures, not power-loss tests; no production approval.'
