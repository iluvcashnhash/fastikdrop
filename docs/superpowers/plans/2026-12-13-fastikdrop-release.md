# FastikDrop desktop release implementation plan

> For agentic workers: use Superpowers executing-plans; user has authorized implementation, repository upload and Windows/macOS releases.

**Goal:** Publish the existing local file transfer utility as FastikDrop in `iluvcashnhash/fastikdrop`, with downloadable Windows and macOS builds.

**Architecture:** Keep the existing Go HTTPS receiver and local browser interface. Add native macOS folder selection and a Finder launchable app bundle. CI tests all supported desktop targets before a main commit can publish a release.

**Tech stack:** Go 1.27.5, embedded JavaScript/CSS, Python 3 packaging, GitHub Actions.

**Spec:** `docs/spec.md`, plus the user's explicit product name, repository and release targets.

## Global constraints

- Product name: FastikDrop; module: github.com/iluvcashnhash/fastikdrop.
- Preserve the repository's MIT license and all transfer/security behavior.
- Four distributable architectures: Windows x64/ARM64 and macOS Intel/Apple Silicon.
- Do not include real certificates, secrets, received files or local build caches in the repository or archives.
- Do not imply Apple Developer signing, notarization or physical iPhone verification without evidence.
- Scope intermediate checks to the change; require complete CI on the exact candidate before main integration and publication.

## Review focus

1. macOS app executable permissions and a working Finder launch without a terminal.
2. Native folder paths containing Unicode, quotes and spaces are data, never script interpolation.
3. Startup errors are visible for Finder users and duplicate launch does not silently strand the dashboard.
4. All downloaded release checksums match exact packaged assets; releases cannot publish failed checks or PR code.
5. Existing files, private keys and incomplete uploads retain their data integrity guarantees across all target filesystems.

## Task 1: Rename and recover the existing implementation

**Files:** source, web assets, tests and documentation; keep LICENSE.

- [x] Check current Drive context and repository tree.
- [x] Create feature branch from existing main and restore the saved source.
- [x] Rename runtime identity, browser storage keys, certificate names, paths and module.
- [x] Run existing Go and frontend suites after the rename.

## Task 2: Native macOS support and distributable packaging

**Files:** platform_other.go, platform_darwin.go, main.go, scripts/build.sh, scripts/package.py, platform and packaging tests.

**Interfaces:** preserve existing platform function signatures. Packaging accepts OS/architecture selections and emits FastikDrop-0.1.0-<OS>-<architecture>.zip; each Mac ZIP contains FastikDrop.app.

- [x] Add focused tests for path handling and app archive executable metadata.
- [x] Implement folder picker, desktop startup behavior and app bundle packaging.
- [x] Run focused tests and build four binaries with correct architecture metadata.

## Task 3: CI, verification and release publication

**Files:** .github/workflows, release scripts, README.md, START-HERE.html, docs/VERIFICATION.md.

**Interfaces:** CI calls the documented packaging entry point. Publication consumes only artifacts from successful checks for the same commit.

- [x] Add pinned actions, native platform tests and WebKit upload smoke test.
- [x] Independently review implementation and resolve material findings.
- [x] Push feature branch and open PR; run full CI on the exact candidate.
- [ ] Integrate only after checks pass, then build and publish v0.1.0 with four archives and checksums.
- [ ] Verify release assets, update the existing Drive project context and provide user download links.

## Review resolutions

Native Mach-O launcher replaces shell executable so signatures survive ZIP extraction. ZIP execute permissions are explicit even on Windows. Equivalent folder paths are no-ops before store locking. Draft release discovery uses authenticated pagination. Added failing regressions before fixes; full local backend/race, frontend, package and publication tests pass. Native CI remains the final integration gate. macOS external volumes without hard links remain unsupported and are documented.

First native CI: both macOS architectures passed, including extracted-app LaunchServices launch and stop. Windows exposed wrapped file-exists classification, fixed with errors.Is. WebKit exposed queued-resume intent overwritten by an aborted attempt, reproduced by deterministic real-client tests and fixed. A second full CI checks the combined corrected candidate before main integration.
