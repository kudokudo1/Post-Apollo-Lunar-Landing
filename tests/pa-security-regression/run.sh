#!/usr/bin/bash
set -euo pipefail
umask 077
suite=$(cd -- "$(dirname -- "$0")" && pwd -P)
export PA_TEST_SOURCE=$(git -C "$suite" rev-parse --show-toplevel)
export PA_TEST_HEAD=$(git -C "$PA_TEST_SOURCE" rev-parse HEAD)
mode=${1:-}
case "$mode" in native|rename|recovery|contention) ;; *) echo 'Usage: run.sh native|rename|recovery|contention [--candidate ABS_BUILD_DIR LIB_SHA256 BROWSER_SHA256]'; exit 2;; esac
shift
if [[ $# == 0 ]]; then
 export PA_TEST_APP="$HOME/Development/Post-Apollo-Browser/build-security-lab-p5c15c4"
 export PA_TEST_LIBRARY_SHA=d915f3544e62ccd5b560aa697e6f6893f6738a45202e922a774fc6d9a76c938b PA_TEST_BROWSER_SHA=1dadc6691f26c36828a5ce09f14164faeab80113efdc229c05fb8409269255d0
 # The qualified default artifact is valid only for the unchanged qualified sources.
 python3 -I - "$PA_TEST_SOURCE" <<'PYCODE'
import hashlib,pathlib,sys
root=pathlib.Path(sys.argv[1])
manifest=root/'tests/pa-security-regression/default-source.sha256'
assert manifest.is_file() and not manifest.is_symlink(), 'missing or unsafe default checksum manifest'
expected={}
for line in manifest.read_text(encoding='ascii').splitlines():
 digest,sep,name=line.partition('  ')
 assert sep and len(digest)==64 and all(c in '0123456789abcdef' for c in digest), 'invalid default checksum'
 path=pathlib.PurePosixPath(name)
 assert name and not path.is_absolute() and '..' not in path.parts and str(path)==name and name not in expected, 'invalid default checksum path'
 expected[name]=digest
assert len(expected)==44, 'incomplete default checksum manifest'
for name,digest in expected.items():
 p=root/name
 assert p.is_file() and not p.is_symlink() and hashlib.sha256(p.read_bytes()).hexdigest()==digest, 'default artifact source mismatch: '+name
PYCODE
elif [[ $# == 4 && $1 == --candidate && $2 == /* && $3 =~ ^[a-f0-9]{64}$ && $4 =~ ^[a-f0-9]{64}$ ]]; then
 export PA_TEST_APP="$2" PA_TEST_LIBRARY_SHA="$3" PA_TEST_BROWSER_SHA="$4"
 echo 'REVIEW: caller must establish build-to-source provenance; binary digests alone do not establish it.'
else echo 'FAIL: invalid candidate arguments'; exit 2; fi
python3 -I - "$PA_TEST_SOURCE" <<'PYCODE'
import pathlib,subprocess,sys,os
root=pathlib.Path(sys.argv[1]); app=pathlib.Path(os.environ['PA_TEST_APP'])
assert app.is_dir() and not any(p.is_symlink() for p in (app,*app.parents)), 'unsafe candidate path'
status=subprocess.check_output(['git','-C',str(root),'status','--porcelain=v1','--untracked-files=all','-z'])
for row in filter(None,status.split(b'\0')):
 assert row.startswith(b'?? tests/pa-security-regression/'), 'checkout has changes outside untracked regression suite'
PYCODE
export PA_TEST_LOG_DIR="$HOME/Development/Post-Apollo-Browser"
case "$mode" in
 contention) exec /usr/bin/bash "$suite/contention.sh" --qualify-native;;
 native) exec /usr/bin/bash "$suite/native.sh" --qualify-native;;
 rename) exec /usr/bin/bash "$suite/rename.sh" --run-browser;;
 recovery) exec /usr/bin/bash "$suite/recovery.sh" --qualify-recovery;;
esac
