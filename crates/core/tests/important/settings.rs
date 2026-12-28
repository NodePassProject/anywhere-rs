use std::collections::BTreeSet;

use anywhere_core::settings::{
    DnsMode, HostMapping, ProxyDns, ProxyMode, QuicPolicy, SettingsSnapshot, TunnelSettings,
};
use anywhere_core::utilities::uuid::Uuid;
use serde_json::{Map, Value, json};

fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        other => panic!("expected an object, found {other}"),
    }
}

#[test]
fn preferences_of_earlier_versions_migrate() {
    let stored = json!({
        "blockQuicEnabled": true,
        "trustedSSIDs": r#"["Home","Office"]"#,
        "alwaysUntrustCellular": true,
        "proxyDNSMode": "plain",
        "proxyDNSPlainServer": "9.9.9.9",
        "identifier": "hardware-id",
        "hostMappings": r#"[{"host":"nas.lan","address":"192.168.1.9"}]"#,
        "ruleSetAssignments": r#"{"ADBlock":"REJECT"}"#,
        "ipRuleDNSMode": "doh",
        "reflectionEnabled": true,
        "allowInsecure": null,
    });

    let snapshot = SettingsSnapshot::from_preferences(object(stored)).unwrap();

    assert_eq!(snapshot.tunnel.quic_policy, QuicPolicy::Blocked);
    assert_eq!(
        snapshot.tunnel.ssid_proxy_modes,
        [
            ("Home".to_owned(), ProxyMode::Direct),
            ("Office".to_owned(), ProxyMode::Direct)
        ]
        .into()
    );
    assert_eq!(snapshot.tunnel.cellular_proxy_mode, Some(ProxyMode::Global));
    assert_eq!(snapshot.tunnel.proxy_dns_mode, DnsMode::Udp);
    assert_eq!(snapshot.tunnel.proxy_dns_udp_server, "9.9.9.9");
    assert_eq!(snapshot.remnawave_hwid.as_deref(), Some("hardware-id"));
    assert_eq!(
        snapshot.tunnel.host_mappings,
        [HostMapping {
            host: "nas.lan".into(),
            address: "192.168.1.9".into(),
        }]
    );
    assert_eq!(snapshot.rule_set_assignments["ADBlock"], "REJECT");
    assert!(!snapshot.tunnel.allow_insecure);

    let structured = json!({
        "blockQuicEnabled": false,
        "ssidProxyModes": [{"ssid": "Cafe", "proxyMode": "global"}],
        "alwaysTrustCellular": true,
    });
    let snapshot = SettingsSnapshot::from_preferences(object(structured)).unwrap();
    assert_eq!(snapshot.tunnel.quic_policy, QuicPolicy::Unblocked);
    assert_eq!(snapshot.tunnel.ssid_proxy_modes["Cafe"], ProxyMode::Global);
    assert_eq!(snapshot.tunnel.cellular_proxy_mode, Some(ProxyMode::Direct));
}

#[test]
fn unreadable_value_does_not_discard_the_rest() {
    let chain = Uuid::from_bytes([7; 16]);
    let stored = json!({
        "proxyMode": 42,
        "selectedConfigurationId": "not-an-identifier",
        "hostMappings": {"nas.lan": "192.168.1.9"},
        "settingOfAFutureVersion": {"enabled": true},
        "blockUDP": true,
        "preventDNSLeak": true,
        "selectedChainId": chain,
    });

    let snapshot = SettingsSnapshot::from_preferences(object(stored)).unwrap();

    assert_eq!(snapshot.tunnel.proxy_mode, ProxyMode::Routed);
    assert_eq!(snapshot.selected_configuration_id, None);
    assert!(snapshot.tunnel.host_mappings.is_empty());
    assert!(snapshot.tunnel.block_udp);
    assert!(snapshot.tunnel.prevent_dns_leak);
    assert_eq!(snapshot.selected_chain_id, Some(chain));
    assert_eq!(
        snapshot.tunnel_settings().legacy_default_target_id,
        Some(chain)
    );
}

#[test]
fn stored_snapshot_reads_back_unchanged() {
    let proxy_dns = ProxyDns {
        mode: DnsMode::Udp,
        udp_server: "8.8.8.8".into(),
        ..ProxyDns::default()
    };
    let tunnel = TunnelSettings {
        allow_insecure: true,
        trusted_certificate_sha256s: vec!["ab".repeat(32)],
        quic_policy: QuicPolicy::Unblocked,
        proxy_mode: ProxyMode::StrictGlobal,
        cellular_proxy_mode: Some(ProxyMode::Direct),
        ssid_proxy_modes: [("Home".to_owned(), ProxyMode::StrictDirect)].into(),
        request_dns_mode: DnsMode::Dot,
        request_dns_udp_server: "9.9.9.9".into(),
        ech_dns_mode: DnsMode::Udp,
        subscription_proxy_dns: [(Uuid::from_bytes([2; 16]), proxy_dns)].into(),
        host_mappings: vec![HostMapping {
            host: "nas.lan".into(),
            address: "192.168.1.9".into(),
        }],
        synthetic_address_excluded_domain_suffixes: vec!["lan".into()],
        ..TunnelSettings::default()
    };
    let mut snapshot = SettingsSnapshot {
        tunnel,
        selected_configuration_id: Some(Uuid::from_bytes([1; 16])),
        subscription_dns_mode: DnsMode::Doh,
        subscription_dns_doh_url: "https://dns.example/dns-query".into(),
        rule_set_assignments: [("ADBlock".to_owned(), "REJECT".to_owned())].into(),
        ..SettingsSnapshot::default()
    };
    snapshot.set_hwid_enabled(true);

    let stored = serde_json::to_string(&snapshot).unwrap();

    assert_eq!(SettingsSnapshot::from_json(&stored).unwrap(), snapshot);
    assert!(snapshot.hwid_header().is_some());
}

#[test]
fn merge_applies_changes_and_reports_them() {
    let original = SettingsSnapshot::default();
    let mut snapshot = original.clone();

    let changes = json!({"blockUDP": true, "proxyMode": "global", "quicPolicy": "blocked"});
    snapshot.merge(object(changes)).unwrap();
    assert!(snapshot.tunnel.block_udp);
    assert_eq!(snapshot.tunnel.proxy_mode, ProxyMode::Global);
    assert_eq!(snapshot.tunnel.quic_policy, QuicPolicy::Blocked);
    let changed: BTreeSet<String> = ["blockUDP", "proxyMode", "quicPolicy"]
        .map(String::from)
        .into();
    assert_eq!(snapshot.changed_keys(&original).unwrap(), changed);

    let removals = json!({"blockUDP": null, "proxyMode": null, "quicPolicy": null});
    snapshot.merge(object(removals)).unwrap();
    assert_eq!(snapshot, original);
}
