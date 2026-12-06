# shellcheck shell=bash
# Sourced, hidden, at the start of demo/demo.tape. Builds mustbreak, the
# demo target (demo/target, a deliberately broken AS) and the AuthZEN PDP
# from e2e/pdp, starts each twice on loopback, once broken and once fixed,
# writes a profile for each AS, and leaves the shell in a throwaway
# directory. Nothing leaves the machine.
# The servers stay jobs of this shell, so they get SIGHUP if the recording
# ends before demo_cleanup runs.
# Build output goes to build.log: on a cold module cache "go: downloading"
# lines would scroll the SETUP_OK marker out of what the tape waits on.
demo_dir=$(mktemp -d "${TMPDIR:-/tmp}/mustbreak-demo.XXXXXX")
demo_pids=()
demo_cleanup() {
  kill "${demo_pids[@]}" 2>/dev/null
  cd "$OLDPWD" 2>/dev/null || :
  rm -rf "$demo_dir"
}
go build -o "$demo_dir/mustbreak" . >>"$demo_dir/build.log" 2>&1 || { tail -20 "$demo_dir/build.log"; demo_cleanup; return 1; }
go build -o "$demo_dir/demo-target" ./demo/target >>"$demo_dir/build.log" 2>&1 || { tail -20 "$demo_dir/build.log"; demo_cleanup; return 1; }
go build -o "$demo_dir/demo-pdp" ./e2e/pdp >>"$demo_dir/build.log" 2>&1 || { tail -20 "$demo_dir/build.log"; demo_cleanup; return 1; }
"$demo_dir/demo-target" --listen 127.0.0.1:19409 2>"$demo_dir/broken.log" &
demo_pids+=($!)
"$demo_dir/demo-target" --listen 127.0.0.1:19410 --fixed 2>"$demo_dir/fixed.log" &
demo_pids+=($!)
"$demo_dir/demo-pdp" --listen 127.0.0.1:19411 --fail-open 2>"$demo_dir/pdp-broken.log" &
demo_pids+=($!)
"$demo_dir/demo-pdp" --listen 127.0.0.1:19412 2>"$demo_dir/pdp-fixed.log" &
demo_pids+=($!)
for name in broken:19409 fixed:19410; do
  cat >"$demo_dir/${name%%:*}.yaml" <<YAML
issuer: http://127.0.0.1:${name##*:}
public_client: { id: public-client, redirect_uri: https://client.example/callback }
confidential_client: { id: confidential-client, secret: s3cret, redirect_uri: https://client.example/callback }
YAML
done
# Wait until both have logged that they listen: a port taken by something
# else makes the target exit instead, and the setup fails.
demo_up() {
  grep -q "demo AS on" "$demo_dir/broken.log" && grep -q "demo AS on" "$demo_dir/fixed.log" &&
    grep -q "AuthZEN PDP on" "$demo_dir/pdp-broken.log" && grep -q "AuthZEN PDP on" "$demo_dir/pdp-fixed.log"
}
for _ in $(seq 100); do
  demo_up && break
  sleep 0.1
done
demo_up || { cat "$demo_dir"/*.log >&2; demo_cleanup; return 1; }
export PATH="$demo_dir:$PATH"
cd "$demo_dir" || { demo_cleanup; return 1; }
export PS1='\[\e[38;2;255;91;20m\]$\[\e[0m\] '
