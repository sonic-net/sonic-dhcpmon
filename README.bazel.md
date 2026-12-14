# DHCP monitor source-owned Bazel targets

Use Bazel 8.5.1. The [Bazel configuration](.bazelrc) uses
[sonic-net/sonic-bazel-registry](https://github.com/sonic-net/sonic-bazel-registry/tree/main)
and the Bazel Central Registry.
The default platform is native AMD64/Trixie. The source daemon preserves all ten
production translation units; runtime/debug TARs and Debian-recipe-derived
installed-package metadata are owned here. Package metadata is not DEB production.

The `dhcpmon_debian` collection in `sonic-build-infra/apt/apt.lock.json`
supplies the Debian headers and libraries for the selected target architecture.
`//:monitor_metadata` uses controls and payloads from that same shared lock
to derive runtime dependencies from the installed daemon. To change a Debian
dependency, update `apt/requests.json` and regenerate the lock in
`sonic-build-infra`, then update this repository's infrastructure version.

```
bazel cquery 'set(//:dhcpmon //:runtime //:runtime.debug_symbols //:util_behavior_test)' --output=files
bazel aquery 'deps(//:util_behavior_test)' --output=jsonproto
bazel test --jobs=2 --local_resources=memory=4096 --nocache_test_results //:util_behavior_test
bazel build --jobs=2 --local_resources=memory=4096 //:runtime //:runtime.debug_symbols //:monitor_metadata
```

Inspect the configured graph before execution. See `tests/README.bazel.md` for
bounded production-utility assertions and their limits. Full monitor health,
dual-ToR, live forwarding, installed-image startup and service deployment
are not established by this unit test.

The **Bazel DHCP monitor** PR checks run on native AMD64 and ARM64 Debian Trixie
runners. Each job sets both the host and target Bazel platform to match the
runner (`x86_64_trixie` or `aarch64_trixie`), builds the runtime and detached
debug TARs, verifies the architecture and matching symbols for `/usr/sbin/dhcpmon`,
checks the generated Debian metadata against the target architecture and binary,
and runs `//:util_behavior_test`. The `dhcpmon-amd64` and `dhcpmon-arm64` CI
artifacts contain the respective TARs, package metadata, checksums, build ID,
test results, and generated Bazel module lock and graph.

## Merge queue CI

`.github/workflows/merge-queue.yml` reuses `bazel.yml`
on `merge_group` events for `master`. The stable `Bazel merge queue`
check passes immediately on PRs, so the existing PR Bazel checks remain
optional. On queue commits it requires every reused Bazel workflow to succeed;
failure, cancellation, skipped jobs or missing results do not pass.
The existing Bazel targets, architecture coverage and artifacts are retained.

After merging this change, a repository administrator must:

1. Keep **all existing required PR checks and their app bindings**. Add
   `Bazel merge queue` with GitHub Actions as its source; do not require the
   individual optional PR Bazel jobs instead.
2. Enable **Require merge queue** for `master` in the same branch protection
   or ruleset. Choose a status-check timeout of **180 minutes**, allowing
   time for Bazel execution and runner startup.
3. Ensure Azure uses the YAML CI trigger for
   `gh-readonly-queue/master/*`. On those refs Azure acknowledges the queue
   without running the legacy builds/tests. Ordinary PR and branch validation
   is unchanged.

Required individual Azure job display names are preserved by agentless queue
acknowledgements, rather than skipping their entire required stages/jobs.

Before broad rollout, enqueue a small PR and confirm Bazel validates the combined
merge-group SHA, the existing required acknowledgements report non-failing
results, and legacy test/scan jobs do not execute on the queue ref. This PR
does not change repository settings or deploy/update any external app.
