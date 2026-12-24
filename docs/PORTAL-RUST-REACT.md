# React + Rust portal implementation

> Historical development checkpoints; implementation details and test counts describe those stages. For current Alpha.4 end-user behavior and support, see [User guide](USER-GUIDE.md) and [Release verification](RELEASE-READINESS.md).

The Rust core remains authoritative. The previous Node portal draft is preserved separately; this phase does not restore the Node server.

## Interface

A responsive local-first workspace using React and TypeScript, Vite production assets, and native Rust HTTP API. A restrained Apple-inspired material/navigation treatment; opaque content surfaces for readable tables. Warm neutral palette, mint identity, colored patch/minor/major cards, animated counters and progress with reduced-motion support; Light, Dark and System modes. Main steps: choose project and branch, see update report, select exactly what to approve; optional compatibility repair only when needed. A project setup wizard asks for exact Git path and branch, schedule and notification preferences, then shows a review. Global notification manager can be copied on setup.

## Trust boundary

Rust binds only to loopback on an ephemeral port, passes a random session token in URL fragment (not HTTP query), requires same-origin host validation and a bearer token on API calls. No CORS, no browser-exposed credentials, no third-party CDN, fixed allowlisted static assets, strict CSP and no public network listener. Mutations require explicit local review of signed setup/plan bindings, never automatically upgrade or send notifications. Project state is shared with CLI and MCP. Git and registry operations run off the async executor; error details and incomplete scans are labeled. Development verification uses synthetic repositories and mock recipients only. The release can bundle compiled React static assets; Node is needed for frontend builds, not the runtime portal.

## Design references

Apple Human Interface Guidelines: Materials (https://developer.apple.com/design/human-interface-guidelines/materials), especially using translucent controls and clear content hierarchy. Prefer accessible contrast and a reduced-motion media query over excessive blur. React (https://react.dev/versions), Vite (https://vite.dev/guide/) and Axum (https://docs.rs/axum/latest/axum/) official technical guidance.

## Scope

Phase 1: functioning dashboard, project wizard, project/branch report, local scan and ignore/plan/review UI. Phase 2: exact interactive approval, isolated preparation, compatibility candidate/review/apply, notification defaults, credentials and delivery preview, scheduler and startup controls. Verify each with deterministic fixtures and manual visual testing before final sanity/push.

## Check history

Manual, scheduled, AI-chat and dirty working-tree checks are recorded in signed local history, keyed by exact registered project ID, canonical repository path and selected branch. Each check records start/end, outcome, commit, mode/source and real counters where a signed report exists. Idle/disabled/busy scheduler polls do not create fake checks; failed/deferred attempts without a scan have no package counts. Keep the last 200 attempts per branch; an old report is read-only and remains visible after project preference updates as long as repository and branch still match. The UI has a Check history view with status/source filters and View report details. MCP also exposes read-only get_check_history and the CLI provides history and history-report. No scan history is invented for earlier unlogged attempts. Compact KPI cards prioritize visible report rows; mobile report cards avoid horizontal scrolling.

## Verified local alpha

The actual Rust HTTP API and React browser UI were tested on Windows with disposable fixtures: project/branch setup, theme switching, desktop/mobile layout, historical report detail and scope rejection. A live public npm fixture passed the browser approval, isolated preparation, validation and apply flow: only the selected dependency changed; the unapproved dependency remained unchanged and the dirty working-tree report was read-only. The package builder fixture verified allowlisted assets and checksum refusal. These checks do not certify all operating-system startup mechanisms, actual provider delivery or real LLM-client installations. Those are separate release gates.
