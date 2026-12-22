# Changelog

This project follows [Semantic Versioning](https://semver.org/). Until 1.0, minor versions may contain breaking changes; they are listed under **Changed**.

## Unreleased

## 0.2.0 - 2026-12-23

### Added

- `send_json()` on every endpoint builder with a JSON response, and `Request::send_json::<T>()`, to send and decode in one step.
- `TransportBuilder::display_error_messages` adds Kibana's error `message`, shortened and on one line, to the `Display` of `Error::Api`. It is off by default.
- `Error::is_not_found` and `Error::is_forbidden`.
- `Security::set_alert_status` sets alert workflow status by alert ID, with typed `AlertStatus` and `AlertStatusUpdate`.
- `Cases::alerts` lists a case's attached alerts, `AlertAttachment` attaches alerts with `add_comment`, and `Case::total_alerts` counts them.
- `roles::Feature` for `GET /api/features` through `Kibana::request`, and `KibanaPrivilege::grant` for feature privileges.
- `Agent::host_name`, `agent_version` and `tag_list`, and `AlertSearch::aggregation`.
- `poll::wait` is public, and `pagination` re-exports `StreamExt` and `TryStreamExt`.
- `QueryRule` builds threshold, EQL and new terms rules, supports threat mappings, references, notes and signal limits, and exposes configured fields. `Security::update_rule` replaces a complete definition by ID.
- `ExportRules::send_export` keeps the NDJSON file and decodes its summary, including missing rule IDs. Alert searches can decode caller-defined hits and aggregations.
- `Security::bulk_rule_action` enables, disables, deletes, duplicates, edits, runs or fills gaps of many rules, with a dry run. `RuleSelection` refuses a blank query, which Kibana reads as every rule.
- `Security::set_alert_status_by_query`, `update_alert_tags` and `update_alert_assignees`, and `CloseReason` for closed alerts.
- `Security::preview_rule`, `rule_tags`, `install_prebuilt_rules` and `prebuilt_rules_status`.
- `Kibana::value_lists` manages the value lists that exception entries refer to, with import, export and cursor paging. `ValueList::reference` gives the reference for `Entry::List`.
- Fleet outputs, Fleet Server hosts and agent download sources can be created, read, changed and deleted. `Fleet::output_health` reports an output's last state.
- `Fleet::update_agent`, `delete_agent` and `agent_tags`; `upgrade_package_policies` and `preview_package_policy_upgrade`; `find_uninstall_tokens` and `get_uninstall_token`.
- `Cases::update_comment`, `delete_comment`, `attach_file`, `push` and `find_by_alert`.
- `QueryRule`, `NewCase`, `NewAgentPolicy`, `AgentPolicyEdit` and `NewPackagePolicy` have a `field` setter for options without a typed one, and `NewPackagePolicy::var` sets package-level variables.
- `DetectionRule::to_replacement` turns a retrieved rule into a body for `Security::update_rule`.
- `ItemEdit::clear_expire_time` makes an expiring exception permanent.
- `ThreatTechnique::mitre` and `with_subtechnique`, and `Threat::with_technique`, for MITRE ATT&CK subtechniques.
- `TransportBuilder::identity` presents a client certificate, for deployments with mutual TLS. API requests still need credentials.
- `Fleet::reassign_agent_action` returns a trackable submission for one agent. `Fleet::wait_for_success` rejects dry runs, incomplete actions and partial failures.
- `NewAgentPolicy::id` and `NewPackagePolicy::id` set stable IDs on creation.
- `ResultExt::optional` maps only HTTP 404 to `None`. Exception entries and list references now support equality.

### Changed

- `DetectionRule::risk_score` is `u8` instead of `f64`, so a rule read back serializes as Kibana sent it. `DetectionRule::severity` and `Case::severity` are `Severity`, and `Case::status` is `CaseStatus`. `Severity` is ordered and, like `CaseStatus`, has a public `as_str` and `Display`.
- Docs no longer promise behaviour Kibana 9.5.5 does not have: package-policy updates are not rejected for a stale `version`, `Cases::find_comments` returns user comments only, and `Spaces::update` merges instead of replacing.
- `RoleDefinition::new` takes `ElasticsearchPrivileges` instead of JSON. Space color and initials are fields rather than entries in `extra`. `Feature::privilege_names` includes minimal and sub-feature privileges.
- Agent counts and embedded package policies are typed. Package policy inputs are a full array by default, including after creation and replacement. `PackagePolicyEdit::inputs` takes `Vec<Value>` instead of `Value`. Request keyed, read-only inputs with `get_package_policy(id).simplified()`.
- `CasePatch::field` refuses a value in which an object repeats a key. It used to keep the last one.
- An explicit `QueryRule::exceptions_list(vec![])` sends an empty array instead of omitting the field.
- `AgentActionStatuses::latest` converts its seconds to the milliseconds Kibana expects. Code that passed milliseconds to work around this must pass seconds.

### Fixed

- Bulk agent actions refuse a blank `AgentSelection::Query` before HTTP, because Kibana reads it as every agent. `AgentSelection::all` selects every agent deliberately.
- `Error::message` and `display_error_messages` include the Security solution's errors, which arrive as a list or an object.
- `FindAgents::pages` and `items` read more than 10,000 agents on Kibana 9.1 and later, from a point-in-time snapshot.
- Docs for `UnenrollAgent` and `BulkUnenrollAgents` had `force` and `revoke` confused: only `revoke` removes an agent immediately. `AgentActionStatuses::date` covers 24 hours, not everything since.
- `Fleet::wait_for_agent_policy` rejects a stale revision higher than the target policy has reached. Equal revisions across policies remain indistinguishable in Kibana.
- `PackagePolicy::edit` sends a policy's own output along. Kibana 8.19 clears an output that is left out, so any edit redirected the integration's data. Once an Enterprise license has ended, Kibana rejects such an edit; the docs of `edit` say how to avoid it.

## 0.1.3 - 2026-12-04

### Changed

- The crate is renamed from `security-client-rs` to `crabana`. Tracing events use the `crabana` target and requests send `User-Agent: crabana/<version>`. `kbn-xsrf` is still `security-client-rs`.

## 0.1.2 - 2026-11-09

### Added

- `Security::search_alerts` searches a space's detection alerts with Elasticsearch query DSL and returns `AlertSearch`.
- `exceptions::query` and `exceptions::item_query` build the Elasticsearch query matching what exception items suppress, as Kibana builds it, to preview an exception against existing alerts.
- `Error::is_conflict` for HTTP 409 responses.
- Typed `DetectionRule::exceptions_list`, `created_by` and `updated_by`, and `ExceptionItem::created_at`, `created_by`, `updated_at` and `updated_by`.

### Changed

- `Security::find_rules` sorts by `created_at`, ascending, unless `sort_field` is set. Unsorted, Kibana pages rules in an unstable order: paging 1846 rules by 100 returned only 1410 distinct rules.
- The newly typed rule and item fields are no longer in `extra`.

## 0.1.1 - 2026-10-24

### Added

- Kibana 8.19.23, 9.0.8, 9.1.10, 9.2.8 and 9.3.8 are supported targets, so the latest patch of 8.19 and of every 9.x minor is tested.

### Changed

- Supported targets are Kibana 9.5.5 and 9.4.8, replacing 9.5.4 and 9.4.7. The 9.5.5 bundle is the new coverage baseline.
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
