#!/bin/sh
# Runs inside the runner container (docker/ext-runner.Dockerfile), with the tree
# in /work: `sh extension/test/firefox/run.sh firefox|e2e|measure`. Started by
# scripts/lanbox-ext.sh and by .github/workflows/extension-firefox.yml.
#
# As root: add the fixture host names to /etc/hosts and hand /work to the test
# user, then run everything else as that user (Firefox does not run as root).
# As the test user: build the test variant (both manifest versions) from the WASM
# package that the caller fetched and checked (/work/wasm.tar.gz; FERRET_WASM_SOURCE=tree and
# FERRET_WASM_COMMIT when the caller built it from the tree, see scripts/wasm-tree.sh), then run the
# specs once per channel. FERRET_CHANNELS, FERRET_MANIFEST, FERRET_GREP and
# FERRET_HEADLESS come from the caller. The specs find the build and the profile
# settings in FERRET_EXT_XPI, FERRET_EXT_UUID and FERRET_EXT_CHANNEL, set here.
#
# A spec that is skipped, or a run in which no test ran, is a failure: a missing
# piece of the environment must never pass as green.
#
# matrix: only 95-matrix.e2e.spec.mjs, on the end-to-end stack like e2e (the stack's CA and setup token come
# from the caller). FERRET_MATRIX_PART, FERRET_MATRIX_SET and FERRET_MATRIX_GREP choose what it runs. The reports
# it writes (FERRET_MATRIX_OUT, /work/test-results/out/u2-matrix) leave the container as a tar archive on stdout,
# as the measure reports do.
#
# passkey-matrix: only 96-passkey-matrix.e2e.spec.mjs, in the Firefox of the fixture container's test network (the network
# of scripts/lanbox-passkey-rp.sh; no e2e stack). The fixture host names are the network's, not /etc/hosts; the fixture's test CA
# (FERRET_PASSKEY_CA_PEM) is trusted by the browser profile and by Node (NODE_EXTRA_CA_CERTS), and localhost (80 and 443) is piped
# to the fixture by test/passkey-rp/forward.mjs. FERRET_PASSKEY_SET, FERRET_PASSKEY_PROVIDER and FERRET_PASSKEY_GREP choose what
# it runs. The reports (FERRET_PASSKEY_OUT, /work/test-results/out/u4-matrix) leave the container as a tar archive on stdout.
#
# measure: only the *.measure.spec.mjs files (the lifetime matrix, hours long). The
# reports they write (FERRET_MEASURE_OUT, /work/test-results/out/ext-measure) leave
# the container as a tar archive on stdout; everything else of this script goes to
# stderr.
set -eu

mode="${1:-firefox}"
cd /work

if [ "$(id -u)" = 0 ]; then
  if [ "$mode" = passkey-matrix ]; then
    # The names come from the network's DNS: nothing is added to /etc/hosts. The demo set runs outside the test network.
    if [ "${FERRET_PASSKEY_SET:-fixtures}" != demo ]; then
      printf '%s\n' "${FERRET_PASSKEY_CA_PEM:?FERRET_PASSKEY_CA_PEM is not set}" > /tmp/passkey-rp-ca.pem
      NODE_EXTRA_CA_CERTS=/tmp/passkey-rp-ca.pem
      export NODE_EXTRA_CA_CERTS
      # Root, for ports 80 and 443, before the privilege drop; the container is a throwaway one with no way out but the test network.
      node test/passkey-rp/forward.mjs rp-a.test >&2 &
      node -e 'const net = require("net"); let n = 0; setInterval(() => { const s = net.connect(443, "127.0.0.1", () => { s.destroy(); process.exit(0); }); s.on("error", () => { if (++n > 40) process.exit(1); }); }, 250);' || { echo "run.sh: the localhost forwarder did not come up" >&2; exit 1; }
    fi
  else
    node extension/test/firefox/harness.mjs hosts >> /etc/hosts
  fi
  chown -R ferret:ferret /work
  exec setpriv --reuid=10001 --regid=10001 --clear-groups env HOME=/home/ferret sh "$0" "$mode"
fi

cd /work/extension
for mv in mv3 mv2; do
  node scripts/build.mjs --browser firefox --manifest "$mv" --variant test --wasm "${FERRET_WASM_SOURCE:-lock}" --wasm-tar /work/wasm.tar.gz >&2
done

case "$mode" in
  firefox) specs=$(ls test/firefox/*.spec.mjs | grep -v '\.e2e\.spec\.mjs$' | grep -v '\.measure\.spec\.mjs$') ;;
  e2e) specs=$(ls test/firefox/*.e2e.spec.mjs | grep -v '/95-matrix\.e2e\.spec\.mjs$' | grep -v '/96-passkey-matrix\.e2e\.spec\.mjs$') ;;
  matrix) specs=test/firefox/95-matrix.e2e.spec.mjs ;;
  passkey-matrix) specs=test/firefox/96-passkey-matrix.e2e.spec.mjs ;;
  measure) specs=$(ls test/firefox/*.measure.spec.mjs) ;;
  *) echo "run.sh: unknown mode $mode" >&2; exit 2 ;;
esac

manifest="${FERRET_MANIFEST:-mv3}"
FERRET_EXT_XPI="/work/extension/dist/ferret-firefox-$manifest-test.xpi"
FERRET_EXT_UUID=$(node -e 'import("/work/extension/test/firefox/profile.mjs").then((m) => console.log(m.FIXED_UUID))')
export FERRET_EXT_XPI FERRET_EXT_UUID
[ -f "$FERRET_EXT_XPI" ] || { echo "run.sh: $FERRET_EXT_XPI is missing" >&2; exit 1; }

channel_list=$(echo "${FERRET_CHANNELS:-release,esr}" | tr ',' ' ')
# shellcheck disable=SC2086
set -- $channel_list
if [ "$#" -eq 0 ]; then
  echo "run.sh: FERRET_CHANNELS names no channel" >&2
  exit 1
fi
for channel in "$@"; do
  case "$channel" in release | esr) ;; *) echo "run.sh: channel $channel is not release or esr" >&2; exit 1 ;; esac
done

# A limit for the whole run of one channel, so a stuck browser cannot hold the container. A spec file has a limit of its own
# (test_timeout, which ends a file whose browser hangs); this one ends a run that hangs outside a file, and must leave room for
# every file of the step. FERRET_STEP_TIMEOUT (lanbox-ext.sh passes it in) sets another one.
step_timeout="${FERRET_STEP_TIMEOUT:-1500}"
test_timeout=600000
if [ "$mode" = e2e ]; then
  # The end-to-end files each start a world of their own on the stack (a browser, a signed-in account, often the web vault in a
  # tab). One channel of the whole step took about 45 minutes on the build host at the gate of editing in the extension (the
  # editing files alone 8 to 9): an hour and a half leaves room for a slower host without letting a hung run sit for long.
  step_timeout="${FERRET_STEP_TIMEOUT:-5400}"
fi
if [ "$mode" = matrix ]; then
  # Every case in two channels takes a while; the limit is for one channel.
  step_timeout="${FERRET_STEP_TIMEOUT:-5400}"
  test_timeout=5400000
  # The autofill-parity suite reports into a folder of its own, so a run of it never overwrites the corpus's reports.
  if [ "${FERRET_MATRIX_SET:-corpus}" = parity ]; then matrix_out_default=/work/test-results/out/u2-matrix-parity; else matrix_out_default=/work/test-results/out/u2-matrix; fi
  FERRET_MATRIX_OUT="${FERRET_MATRIX_OUT:-$matrix_out_default}"
  export FERRET_MATRIX_OUT
  mkdir -p "$FERRET_MATRIX_OUT"
fi
if [ "$mode" = passkey-matrix ]; then
  step_timeout="${FERRET_STEP_TIMEOUT:-5400}"
  test_timeout=5400000
  FERRET_PASSKEY_OUT="${FERRET_PASSKEY_OUT:-/work/test-results/out/u4-matrix}"
  export FERRET_PASSKEY_OUT
  mkdir -p "$FERRET_PASSKEY_OUT"
fi
if [ "$mode" = measure ]; then
  # Hours, not minutes: every cell waits for its window.
  step_timeout="${FERRET_STEP_TIMEOUT:-21600}"
  test_timeout=21600000
  FERRET_MEASURE_OUT="${FERRET_MEASURE_OUT:-/work/test-results/out/ext-measure}"
  export FERRET_MEASURE_OUT
  mkdir -p "$FERRET_MEASURE_OUT"
fi
# The gate's e2e step, and a firefox step that was asked for them (FERRET_SHOTS_OUT of lanbox-ext.sh): the screenshots the specs
# take (FERRET_SHOTS_DIR) leave the container as a tar archive on stdout, as the measure reports do.
if { [ "$mode" = e2e ] || [ "$mode" = firefox ]; } && [ "${FERRET_EXT_SHOTS:-0}" = 1 ]; then
  FERRET_SHOTS_DIR=/work/test-results/out/gate-shots
  export FERRET_SHOTS_DIR
  mkdir -p "$FERRET_SHOTS_DIR"
fi
failed=0
for channel in $channel_list; do
  echo "run.sh: channel $channel" >&2
  report=$(mktemp)
  set -- --test --test-force-exit --test-concurrency=1 "--test-timeout=$test_timeout"
  if [ -n "${FERRET_GREP:-}" ]; then
    set -- "$@" "--test-name-pattern=$FERRET_GREP"
  fi
  status=0
  # shellcheck disable=SC2086
  if [ "${FERRET_HEADLESS:-1}" = 0 ]; then
    FERRET_CHANNELS=$channel FERRET_EXT_CHANNEL=$channel timeout --kill-after=30 "$step_timeout" xvfb-run -a -s "-screen 0 1280x1024x24" node "$@" $specs > "$report" || status=$?
  else
    FERRET_CHANNELS=$channel FERRET_EXT_CHANNEL=$channel timeout --kill-after=30 "$step_timeout" node "$@" $specs > "$report" || status=$?
  fi
  cat "$report" >&2
  if [ "$status" -ne 0 ]; then
    failed=1
  fi
  if ! grep -q '^# pass [1-9]' "$report"; then
    echo "run.sh: no test passed on $channel" >&2
    failed=1
  fi
  # The spec file itself counts as a passed test, so a run that registered no test would pass the check above: the self-test
  # of the passkey matrix has to be there, and has to have passed (the demo set has no fixture container and no self-test).
  if [ "$mode" = passkey-matrix ] && [ "${FERRET_PASSKEY_SET:-fixtures}" != demo ] && ! grep -q '^ *ok [0-9]* - virtual_authenticator_and_fixture_tls_work_in_both_channels' "$report"; then
    echo "run.sh: the self-test of the passkey matrix did not run or did not pass on $channel" >&2
    failed=1
  fi
  if ! grep -q '^# skipped 0$' "$report"; then
    echo "run.sh: a test was skipped on $channel (the environment is incomplete)" >&2
    failed=1
  fi
  rm -f "$report"
done
if [ -n "${FERRET_SHOTS_DIR:-}" ]; then
  tar -c -C "$(dirname "$FERRET_SHOTS_DIR")" "$(basename "$FERRET_SHOTS_DIR")"
fi
if [ "$mode" = matrix ]; then
  # The reports, also of a run that failed.
  tar -c -C "$(dirname "$FERRET_MATRIX_OUT")" "$(basename "$FERRET_MATRIX_OUT")"
fi
if [ "$mode" = passkey-matrix ]; then
  # The reports, also of a run that failed.
  tar -c -C "$(dirname "$FERRET_PASSKEY_OUT")" "$(basename "$FERRET_PASSKEY_OUT")"
fi
if [ "$mode" = measure ]; then
  # The reports, also of a run that failed: what was measured is still worth having.
  tar -c -C "$(dirname "$FERRET_MEASURE_OUT")" "$(basename "$FERRET_MEASURE_OUT")"
fi
exit $failed
