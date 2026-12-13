# FastikDrop 0.1.0

Build a private, original utility for sending photos, videos and other files from an iPhone to a Windows laptop. User explicitly requested implementation rather than an existing app. Default: both devices on the same reachable LAN. No cloud, accounts, telemetry, or external runtime at install time.

## Product
- One Windows executable (x64 and ARM64), with all web assets embedded. It opens a local browser dashboard and remains running in its console. Closing that console stops receiving. No claim of system-tray integration in v1.
- Desktop dashboard: connection QR, destination folder, current transfers, received file history, renew QR, open folder, stop receiving.
- iPhone Safari: pair via QR, select photos/videos or arbitrary files, queue, actual progress/speed, pause/resume/cancel, checksum verification. Keep Safari foreground; after reload/restart reselect the same file to resume. No automatic Photos-library scan and no system Share Extension in v1.
- Display original-file transport honestly: application never recompresses, but iOS picker/export may supply a converted representation.
- Russian UI, calm light lilac design, accessible contrast, usable on 390px phone and laptop. No third-party fonts/CDNs.

## Transport and security
- Go server. Admin HTTP listener strictly on IPv4 loopback with per-launch random bearer. LAN HTTPS listener with per-device local certificate. No plaintext upload fallback. A minimal HTTP help listener exposes only the public certificate/profile and instructions, never uploads, pairing tokens, session data, or file listings.
- Self-signed certificate: explain Safari's first-visit warning and offer optional Apple certificate/profile setup with explicit fingerprint comparison. Do not silently install trust, change firewall, or suggest disabling browser/Windows protection globally.
- QR contains HTTPS URL with random one-use 256-bit pairing secret in fragment, expiring after ten minutes. Exchange via JSON POST. Sessions live only until process exits (max 24h), no cookies. No CORS. Validate Host and Origin. CSP blocks third-party requests, scripts, frames and inline execution.
- Upload chunks are at most 4MiB. Offset + SHA256 required; duplicate chunk retries are idempotent only for matching bytes. Stream to staging file, bounded memory; full SHA256 must match before publication.
- Manifest and part file persist for restart resume. A client-generated 256-bit resumeKey is hashed on server; no resume access by filename alone. Reselecting a file computes fingerprint from metadata + first/last 64KiB; full final hash remains authoritative.
- Reject traversal, Windows device names, executable/script extensions, alternate data streams and unsafe filenames. Save only under chosen directory, do not overwrite existing files. Enforce 50GiB/file and a bounded number of unfinished transfers. Finalize by exclusive destination creation with verified bytes; preserve partial on failure.
- Test auth/CSRF/host guards, corrupt and repeated chunks, resume across server restart, final hash mismatch, zero-byte files, duplicate filenames, Unicode filenames, disk/write errors where possible.

## API contract
Admin header Authorization: Bearer <fragment admin token>; phone header Authorization: Bearer <session token>. JSON errors {error:string, code:string, offset?:number}. Times ISO8601.

GET /api/admin/state -> {version,deviceName,saveDir,phoneURLs:[{label,url,qr,helpURL}],pairExpiresAt,certificateFingerprint,transfers:[{id,name,size,offset,status,sha256,savedName,updatedAt,error}],phoneConnected,hasPending}
POST /api/admin/new-pair {} -> same state
POST /api/admin/settings {saveDir} -> same state (only if no unfinished transfers)
POST /api/admin/choose-folder {} -> same state (Windows/macOS native folder dialog; cancelled returns unchanged)
POST /api/admin/open-folder {} -> {ok:true}
POST /api/admin/clear-partials {} -> same state; explicit desktop confirmation; completed files never removed
GET /api/admin/profile -> public mobileconfig, admin bearer required
POST /api/admin/stop {} -> {ok:true}

POST /api/pair {code,deviceName} -> {token,deviceName,chunkSize,maxFileSize}
GET /api/session -> {deviceName,chunkSize,maxFileSize}
POST /api/uploads {name,size,lastModified,mime,fingerprint,resumeKey} -> {id,name,offset,status,chunkSize,sha256?,savedName?}
GET /api/uploads/{id} -> same upload shape; X-Resume-Key required for any upload-specific access
PUT /api/uploads/{id}/chunk?offset=N raw bytes; X-Chunk-SHA256 and X-Resume-Key -> {offset}
POST /api/uploads/{id}/finish {sha256}; X-Resume-Key -> {id,name,offset,status,sha256,savedName}
DELETE /api/uploads/{id}; X-Resume-Key -> {ok:true} removes partial only, never completed user files

All API requests use application/json where applicable. Phone static assets /app.js, /styles.css, /sha256.js and /icon.svg; GET / returns phone HTML. Admin uses /admin.js and same styles/icon.

## Delivery
Windows ZIP with x64 exe, ARM64 exe, Russian START-HERE.html, checksum manifest, complete source ZIP. Build and test Linux server, compile Windows binaries, browser integration in installed headless Chromium/WebKit if available. State clearly that real iPhone and Windows execution have not been tested in this environment.

## Review additions
- Exclusive OS file locks protect both installation state and each destination staging directory. A second receiver cannot concurrently modify the same partials. Locks release on process exit.
- Administrative partial cleanup handles lost browser keys; pending checks inspect all entries independently of history display limits.
- Actual certificate SHA256 must be checked in trusted iOS certificate details before enabling root trust. The HTTP helper fingerprint alone is not authentication. Authenticated loopback profile download provides an alternative delivery path for public certificate data.

## FastikDrop release extension, 13 December 2026

Publish the same receiver as FastikDrop in iluvcashnhash/fastikdrop, preserving the MIT license. Distribute Windows x64/ARM64 and macOS Intel/Apple Silicon (macOS 13+) archives. macOS uses a Finder launchable .app with native folder selection, visible startup errors and authenticated dashboard reopening. No Developer ID signing or Apple notarization is claimed. Native CI and WebKit smoke gates must pass before publishing the exact tested commit.
