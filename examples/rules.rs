//! Print disabled rule definitions as NDJSON, without connecting to Kibana.
use crabana::security::{QueryRule, Threat};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let failures = QueryRule::new(
        "Login failures",
        "Ten failures per source",
        "event.outcome: failure",
    )
    .rule_id("login-failures")
    .threshold(["source.ip"], 10)?
    .threat([Threat::mitre("TA0006", "Credential Access").technique("T1110", "Brute Force")])
    .note("Check whether the source is a shared gateway.");

    let new_source = QueryRule::new(
        "New login source",
        "New user and IP pair",
        "event.outcome: success",
    )
    .rule_id("new-login-source")
    .new_terms(["user.name", "source.ip"], "now-7d")?;

    let logins = QueryRule::eql(
        "Successful logins",
        "Successful authentication events",
        r#"authentication where event.outcome == "success""#,
    )
    .rule_id("successful-logins");

    for rule in [failures, new_source, logins] {
        println!("{}", serde_json::to_string(&rule)?);
    }
    Ok(())
}
