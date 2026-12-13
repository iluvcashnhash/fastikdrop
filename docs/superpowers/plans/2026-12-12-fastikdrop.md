# FastikDrop Implementation Plan

> **For agentic workers:** Use superpowers:executing-plans with independent frontend implementation and final security review. User requested continuous implementation; no additional approval gate.

**Goal:** Deliver a working Windows receiver and iPhone Safari sender for private local file transfer.

**Architecture:** A Go executable embeds a local dashboard and a mobile web interface. Authenticated HTTPS chunk transfers use on-disk manifests and SHA256 verification. Desktop control is loopback-only.

**Tech Stack:** Go standard library, a small pinned QR encoder, plain HTML/CSS/JavaScript, incremental SHA256 implementation.

**Spec:** docs/spec.md

## Global Constraints
- One executable, no cloud, no runtime install, no fork of an existing transfer app.
- Foreground Safari, 4MiB chunks, 50GiB per-file ceiling, authenticated resumable uploads.
- No overwrite, no traversal, no external assets, TLS required for file content.

## Review Focus
- Lost response after a successful chunk must resume without corruption.
- Restart preserves partial bytes but revokes network sessions.
- A hostile web page or remote host cannot control desktop settings.
- Same filename never overwrites a previous user file.
- Browser UI must handle revoked/expired sessions and actual network failures honestly.

### Task 1: Durable transfer engine
Files: transfer.go, transfer_test.go.
- [x] Write tests for chunk hash rejection, offset recovery, restart resume, duplicate names and bad paths; observe RED.
- [x] Implement Store.Create/Get/Chunk/Finish/Cancel with bounded bytes, manifest persistence and exclusive publication.
- [x] Run tests, inspect failures, fix and record passing output.

### Task 2: Server, certificates and desktop bootstrap
Files: server.go, server_test.go, cert.go, main.go, platform_*.go.
- [x] Test pair expiry/one-use, auth, Origin/Host rejection and separation of LAN/admin surfaces.
- [x] Implement listeners, one-use pairing, public trust helper, local dashboard control and embedded assets.
- [x] Start Linux executable and exercise real TLS request chain.

### Task 3: Usable mobile and desktop interfaces
Files: web/index.html, web/admin.html, web/app.js, web/admin.js, web/styles.css, web/sha256.js.
- [x] Implement against the API in docs/spec.md; checksum chunks incrementally, keep resume keys local.
- [x] Verify SHA256 against known/Node vectors and perform browser upload/pause/retry/finish flows.
- [x] Inspect desktop and phone screenshots and correct layout issues.

### Task 4: Review and delivery
Files: README.md, START-HERE.html, scripts/build.sh, package outputs.
- [x] Independent review of file/auth boundaries; fix material issues with regression tests.
- [x] Run relevant Go suite/race/vet, browser integration and Windows cross-compilation.
- [x] Package binaries, sources, instructions and SHA256 values; persist deliverables and project record.
