# Maintenance track — 2026-12

This branch stabilizes the existing application; it does not replace it.

## Changes in this increment
- Treat all report contents as text before applying fixed HTML formatting.
- Add a restrictive offline report Content Security Policy and regression tests.
- Make syntax and unit tests blocking on Windows and Linux; retain full legacy lint as an explicitly advisory check.

## Next work
- Process lifecycle: independent deadlines, cancellation, cleanup and truthful status; test with synthetic processes.
- Separate UI from read-only Windows audit collectors.
- Distinguish observations from verified findings; persist evidence and project identity.
- Replace broad antivirus compatibility actions with an isolated lab readiness workflow. No automatic host protection changes.
- Keep existing API/configuration compatible pending an explicit future decision. Avoid internet exposure; private-network use is not equivalent to authentication.
- Move reusable defensive collectors and reporting interfaces into the future platform only after contract and regression tests. Preserve provenance and license.

Main remains a separately maintained product. Migration requires review, parity tests, release notes, and rollback. No automatic retirement.

## Second increment
The common BaseModule runner now has a 600s default deadline and cooperative cancellation. Structured process events distinguish normal exit, timeout and cancellation; direct child termination is bounded. Module-specific subprocess paths, complete process-tree/container cleanup, UI shutdown and appropriate per-module deadline configuration still require review. Tests launch only synthetic local Python subprocesses.
