//! Standalone harness for the SNMPv3 context_name fix (vendor/snmp2 build()).
//!
//! Exercises `query_bridge_port_mapping` / `query_bridge_fdb` directly against a
//! real device without registering a second daemon in the live Scanopy instance.
//! All credential material comes from environment variables so it never has to
//! pass through a chat transcript or shell history — run with `--env-file`:
//!
//!   docker run --rm --env-file /path/to/fdb-test.env scanopy-daemon:fdb-fix-test \
//!       fdb-test
//!
//! Required env vars:
//!   FDB_TEST_TARGET_IP        e.g. 10.0.20.2
//!   FDB_TEST_SECURITY_NAME
//!   FDB_TEST_AUTH_PASSWORD
//!   FDB_TEST_PRIV_PASSWORD
//! Optional:
//!   FDB_TEST_CONTEXT_NAME     e.g. vlan-20 (default: empty/default context)
//!   FDB_TEST_AUTH_PROTOCOL    sha1 | sha256 (default: sha1)
//!   FDB_TEST_PRIV_PROTOCOL    aes128 | aes256 (default: aes128)
//!   FDB_TEST_PORT             default: 161

use scanopy::daemon::discovery::integration::snmp::{query_bridge_fdb, query_bridge_port_mapping};
use snmp2::AsyncSession;
use std::env;
use std::net::IpAddr;
use std::time::Duration;
use tokio::time::timeout;

fn env_var(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("missing required env var {name}"))
}

#[tokio::main]
async fn main() {
    let ip: IpAddr = env_var("FDB_TEST_TARGET_IP")
        .parse()
        .expect("FDB_TEST_TARGET_IP must be a valid IP address");
    let port: u16 = env::var("FDB_TEST_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(161);
    let security_name = env_var("FDB_TEST_SECURITY_NAME");
    let auth_password = env_var("FDB_TEST_AUTH_PASSWORD");
    let priv_password = env_var("FDB_TEST_PRIV_PASSWORD");
    let context_name = env::var("FDB_TEST_CONTEXT_NAME").unwrap_or_default();

    let auth_protocol = match env::var("FDB_TEST_AUTH_PROTOCOL")
        .unwrap_or_else(|_| "sha1".to_string())
        .to_lowercase()
        .as_str()
    {
        "sha256" => snmp2::v3::AuthProtocol::Sha256,
        _ => snmp2::v3::AuthProtocol::Sha1,
    };
    let priv_cipher = match env::var("FDB_TEST_PRIV_PROTOCOL")
        .unwrap_or_else(|_| "aes128".to_string())
        .to_lowercase()
        .as_str()
    {
        "aes256" => snmp2::v3::Cipher::Aes256,
        _ => snmp2::v3::Cipher::Aes128,
    };

    println!(
        "Target: {ip}:{port}  user={security_name}  context={context_name:?}  auth={auth_protocol:?}  priv={priv_cipher:?}"
    );

    let security = snmp2::v3::Security::new(security_name.as_bytes(), auth_password.as_bytes())
        .with_auth_protocol(auth_protocol)
        .with_auth(snmp2::v3::Auth::AuthPriv {
            cipher: priv_cipher,
            privacy_password: priv_password.into_bytes(),
        })
        .with_context_name(context_name.as_bytes());

    let target = format!("{ip}:{port}");
    let mut session: Box<AsyncSession> = Box::new(
        timeout(
            Duration::from_secs(5),
            AsyncSession::new_v3(&target, 0, security),
        )
        .await
        .expect("timeout creating session")
        .expect("failed to create SNMPv3 session"),
    );

    timeout(Duration::from_secs(5), session.init())
        .await
        .expect("timeout during SNMPv3 engine discovery")
        .expect("SNMPv3 engine discovery/authentication failed");

    println!("SNMPv3 session established, engine discovery OK. Walking bridge tables...");

    let bridge_ports = query_bridge_port_mapping(&mut session, ip)
        .await
        .expect("query_bridge_port_mapping failed");
    println!(
        "dot1dBasePortIfIndex: {} entries, complete={}, reason={:?}",
        bridge_ports.records.len(),
        bridge_ports.complete,
        bridge_ports.reason
    );
    for (port, if_index) in &bridge_ports.records {
        println!("  bridge port {port} -> ifIndex {if_index}");
    }

    let fdb = query_bridge_fdb(&mut session, ip, &bridge_ports)
        .await
        .expect("query_bridge_fdb failed");
    println!(
        "Bridge FDB: {} entries, complete={}, unsupported={}, reason={:?}, discarded={}",
        fdb.records.len(),
        fdb.complete,
        fdb.unsupported,
        fdb.reason,
        fdb.discarded
    );
    for entry in &fdb.records {
        println!("  {entry:?}");
    }
}
