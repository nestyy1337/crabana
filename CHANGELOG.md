# Changelog

This project follows [Semantic Versioning](https://semver.org/). Until 1.0, minor versions may contain breaking changes; they are listed under **Changed**.

## Unreleased

### Added

- Kibana 8.19.23, 9.0.8, 9.1.10, 9.2.8 and 9.3.8 are supported targets, so the latest patch of 8.19 and of every 9.x minor is tested.
- `Security::search_alerts` searches a space's detection alerts with Elasticsearch query DSL and returns `AlertSearch`.
- `exceptions::query` and `exceptions::item_query` build the Elasticsearch query matching what exception items suppress, as Kibana builds it, to preview an exception against existing alerts.
- `Error::is_conflict` for HTTP 409 responses.
- Typed `DetectionRule::exceptions_list`, `created_by` and `updated_by`, and `ExceptionItem::created_at`, `created_by`, `updated_at` and `updated_by`.

### Changed

- The crate is renamed from `security-client-rs` to `crabana`. Tracing events use the `crabana` target and requests send `User-Agent: crabana/<version>`. `kbn-xsrf` is still `security-client-rs`.
- Supported targets are Kibana 9.5.5 and 9.4.8, replacing 9.5.4 and 9.4.7. The 9.5.5 bundle is the new coverage baseline.
- `Security::find_rules` sorts by `created_at`, ascending, unless `sort_field` is set. Unsorted, Kibana pages rules in an unstable order: paging 1846 rules by 100 returned only 1410 distinct rules.
- The newly typed rule and item fields are no longer in `extra`.
- `Fleet::find_agent_policies` no longer requests agent counts, because Kibana 8.19 rejects `withAgentCount`. Call `with_agent_count(true)` to populate `AgentPolicy::agents`.

## 0.1.0 - 2026-10-01

Initial release.

### Added

- `http::Transport` with Basic, API key and bearer credentials, custom root certificates, proxies, timeouts, a response size limit and Elastic Cloud ID support.
- `Kibana` client with space scoping and one builder per endpoint for detection rules, exception lists, cases, Fleet, spaces and roles.
- `Kibana::request` for routes without a named builder.
- `pages()` and `items()` streams on paginated builders, with bounded variants and distinct errors for an unexpected page and an exhausted page limit.
- `Fleet::wait_for_action`, `wait_for_upload` and `wait_for_agent_policy` with deadlines.
- `Error::message` and `Error::retry_after` for error responses.
- Optional `tracing` feature with separate debug events for response headers and buffered body reads.
- `into_request()` on endpoint builders and `CasePatch::field` for additional server options.
- Typed agent policy revision, tags and last check-in, rule execution summaries, and per-object import failures with separate rule, exception and connector outcomes.
- Reviewed workflow contracts for Kibana 9.5.4 and 9.4.7, with explicit live success and rejection evidence.
- Schema drift checks across pinned supported versions, with shared request and response fixtures validated against OpenAPI and exercised by Rust tests.
- Resource-derived exception and package-policy edits, with namespace-carrying exception targets and append-only comments.
- Agent-policy edits that retain the retrieved inactivity timeout, and explicit clearing of data output selections with JSON null.
- Forward-compatible Fleet action and upload statuses, and `WaitOutcome::Vanished` for resources that disappear after being seen.
- `RuleSchedule` and checked patch fields, with `unchecked_field` for deliberate overrides.
- Response status and headers on body-read, response-limit and decode errors.

### Changed

- Prerelease consumers must read import errors through `ImportFailure` fields instead of JSON indexing. Agent policy revision, tags and last check-in and rule execution summaries now have named fields instead of entries in `extra`.
- `Error::Decode.source` is a `DecodeError`. It retains category and location for logging; the original Serde error is available through `as_serde_error()`.
- Exception updates accept edits from retrieved resources. Package-policy updates accept full edits or explicit simplified replacements.

### Fixed

- Polling enforces deadlines across requests, retains the last observed state and sends no request after the deadline.
- Fleet action waits expand their history lookup beyond the first 100 documents without skipping deduplicated actions, up to 10,000 documents.
- Response and decode-error diagnostics omit query values and response values, including error source chains.
- The recovery example bounds requests and retry backoff with one overall timeout.
- Stream body failures retain response status, headers and delivered byte counts. Mutation recovery reconciles size-limit failures too.
- Space and generic agent-policy updates reject conflicting URL and body IDs before HTTP.
- Full package-policy edits remove response-only compiled inputs. Simplified responses must be fetched in full before editing, and safe edits require concurrency tokens.
- JSON duplicate-key validation preserves encoded numbers and rejects unsupported integers during field composition.
- Rejected paths omit query and fragment values from tracing, and cloned construction errors keep their category.
- Checked rule patches protect paired schedule fields.
