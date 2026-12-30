# gatekeeper-io: Roadmap

| Version | Status | Scope |
|---|---|---|
| 0.1.0 | done | core types, the main path, in-memory stores, unit and integration tests |
| 0.2.0 | done | design lock: API settled with the server and router crates, docs, examples |
| 0.3.0 | done | property tests, fuzz targets, benchmarks, the end-to-end sign-in scenario |
| 0.4.0 | done | the `web-net` feature on web-net 0.7 (cookie on identity and denial) |
| 0.5.0 | done | hardening: schema fingerprint in sessions, issuer-bound stages, bounded audit, audited factor changes |
| 0.6.0 | done | on auth-gate 0.5 and access-gate 0.5 (role edits end stale sessions) |
| 0.7.0 | done | on web-net 0.11 (serve-net 0.9); store outages answer a retryable 503 |
| 0.8.0 | done | csrf-sec 0.11 and web-net 0.14; sign-in through web-net works end to end (shared CSRF binding), CSRF signals by reason |
| 0.9.0 | done | csrf-sec 1.0.0-rc.1 and web-net 0.15 |
| 0.10.0 | done | web-net 0.16 (serve-net 0.12) |
| 0.10.1 | done | `check_totp`: a fresh authenticator code from the signed-in account, counted and audited |
| 0.10.2 | done | on auth-gate 0.5.4: the step-up check has its own count |
| 0.11.0 | next | on auth-gate 0.6: sign-in limits in place of the account lock, the known-browser cookie |
| 0.11.1 | next | a passkey as proof for one dangerous action (`action_challenge`, `check_passkey`) |
| 0.12.0 | | the schema as configuration (same compile as code); a guest output-cache hook (who may be served from cache); role changes that refresh live sessions instead of ending them |
| 0.13.0 | | a one-call login page and submit (Tier 1 for sign-in); wire the security bridge to the in-process event bus once it exists; per-source scoring hooks for the connection gate |
| 0.14.x | | polish and freeze |
| 1.0.0 | maintainer's call | after real use end to end and an adversarial review |

## Publishing order

access-gate and auth-gate publish first; until then this crate resolves them through an untracked `.cargo/config.toml` `[patch.crates-io]`, and its CI cannot pass.
