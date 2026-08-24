//! SNMP Query Functions
//!
//! Functions for querying SNMP data from devices.

use anyhow::Result;
use snmp2::{Oid, Value};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use tokio::time::timeout;
use tracing::{debug, trace, warn};

use crate::daemon::discovery::service::warnings::{MalformedNeighbourReason, ShortfallReason};
use crate::server::snmp::resolution::lldp::canonical_mac;

use super::oids::{self, oid_to_vec, parse_oid};
use super::session::{MAX_WALK_ENTRIES, SNMP_TIMEOUT};
use super::types::{
    ArpEntry, BridgeFdbEntry, CdpNeighbor, DeviceInventory, IfTableEntry, IpAddrEntry,
    LldpLocalInfo, LldpLocalPort, LldpNeighbor, PortVlanMembership, SystemInfo, VlanInfo,
};
use super::values::{
    parse_lldp_mgmt_addr, parse_portlist_bitmap, qbridge_fdb_index_to_mac, value_to_i32,
    value_to_ip, value_to_mac, value_to_string, value_to_u16, value_to_u64, value_type_name,
};

/// Varbinds requested per getbulk round when walking a table subtree.
const BULK_MAX_REPETITIONS: u32 = 20;

/// A single `getbulk` round-trip's non-error outcome. Transport failures (timeouts,
/// session errors) are the `Err` arm of the returned `Result`; the one legitimate
/// non-error signal is an agent that refuses getbulk, which the walk retries via getnext.
/// Varbinds borrow the session's response buffer (`snmp2::Value<'a>` holds `&'a [u8]`
/// for octet strings), so a page is only valid while the session stays borrowed.
pub type Varbinds<'a> = Vec<(Vec<u64>, Value<'a>)>;

pub enum WalkPage<'a> {
    /// Decoded varbinds in wire order, OIDs as sub-id vectors.
    Varbinds(Varbinds<'a>),
    /// Agent rejected getbulk (e.g. SNMPv1) — retry from the same OID with getnext.
    BulkUnsupported,
}

/// The two SNMP operations `walk_subtree` needs. Abstracting them keeps the walk loop
/// transport-agnostic so its termination logic is unit-testable without a live UDP
/// socket. Two implementors only: `Box<AsyncSession>` in production (below) and a
/// canned-page mock under `#[cfg(test)]`.
#[async_trait::async_trait]
pub trait SnmpWalkTransport: Send {
    async fn walk_getbulk<'a>(
        &'a mut self,
        from: &[u64],
        max_repetitions: u32,
    ) -> Result<WalkPage<'a>>;
    async fn walk_getnext<'a>(&'a mut self, from: &[u64]) -> Result<Varbinds<'a>>;
}

#[async_trait::async_trait]
impl SnmpWalkTransport for Box<snmp2::AsyncSession> {
    async fn walk_getbulk<'a>(
        &'a mut self,
        from: &[u64],
        max_repetitions: u32,
    ) -> Result<WalkPage<'a>> {
        let oid = Oid::from(from).map_err(|_| anyhow::anyhow!("invalid walk OID"))?;
        match timeout(SNMP_TIMEOUT, self.getbulk(&[&oid], 0, max_repetitions)).await {
            Ok(Ok(pdu)) => Ok(WalkPage::Varbinds(
                pdu.varbinds.map(|(o, v)| (oid_to_vec(&o), v)).collect(),
            )),
            // A response that fails request-id or community validation is a session that has lost
            // sync with its own traffic, not an agent declining getbulk — treating it as "no bulk
            // support" produced a silently short table that still claimed to be complete. The
            // error type is preserved rather than formatted so `is_desync` can recognise it
            // without matching on message text.
            Ok(Err(e @ (snmp2::Error::RequestIdMismatch | snmp2::Error::CommunityMismatch))) => {
                Err(anyhow::Error::new(e).context("SNMP session desynchronized"))
            }
            Ok(Err(_)) => Ok(WalkPage::BulkUnsupported),
            Err(_) => Err(anyhow::anyhow!("getbulk timed out")),
        }
    }

    async fn walk_getnext<'a>(&'a mut self, from: &[u64]) -> Result<Varbinds<'a>> {
        let oid = Oid::from(from).map_err(|_| anyhow::anyhow!("invalid walk OID"))?;
        match timeout(SNMP_TIMEOUT, self.getnext(&oid)).await {
            Ok(Ok(pdu)) => Ok(pdu.varbinds.map(|(o, v)| (oid_to_vec(&o), v)).collect()),
            Ok(Err(e)) => Err(anyhow::Error::new(e).context("getnext failed")),
            Err(_) => Err(anyhow::anyhow!("getnext timed out")),
        }
    }
}

/// Walk the OID subtree rooted at `base_oid_str`, invoking `on_entry(suffix, value)`
/// for every varbind under it, where `suffix` is the OID sub-ids after the base.
///
/// Uses SNMP `getbulk` for throughput (one round returns up to `BULK_MAX_REPETITIONS`
/// varbinds instead of one per round-trip) and transparently falls back to `getnext`
/// if the agent rejects getbulk (e.g. SNMPv1).
///
/// How many times one walk step will re-issue its request after reading someone else's answer.
///
/// Small deliberately. A retry costs one round trip and only happens on a genuine desync, but a
/// device that is *persistently* answering out of step should be reported as truncated rather
/// than have the scan spin on it.
const MAX_DESYNC_RETRIES: u8 = 2;

/// Whether this error means the session read an answer to a question nobody is waiting for.
///
/// The daemon abandons SNMP requests constantly — 5s per query, 60s per walk — and keeps using
/// the session afterwards. `drain_stale` clears the socket before each send, but a response still
/// in flight from an abandoned request lands *after* that drain and is read by the next `recv`,
/// where it fails validation. That is a transient belonging to the previous request, not a
/// verdict on this one, and ending the walk on it turned one slow answer into a truncated table
/// — visible in a customer log as `GET timeout` followed immediately by `RequestIdMismatch`.
///
/// Re-issuing is safe precisely because the failed read *consumed* the stale datagram, so the
/// retry cannot be served the same one again.
fn is_desync(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<snmp2::Error>(),
            Some(snmp2::Error::RequestIdMismatch | snmp2::Error::CommunityMismatch)
        )
    })
}

/// Returns why the walk stopped. [`WalkStop::is_complete`] is true when the subtree was walked
/// to its natural end (or the agent said it has no such OID) and false when it was cut short by
/// `MAX_WALK_ENTRIES`, a session error, a timeout, a non-advancing OID, or an abnormal empty
/// response — callers that prune against a full table (see `walk_if_table`, GH #649) must treat
/// an incomplete walk as partial. The reason itself is returned rather than collapsed to a bool
/// because "the agent has no such OID" and "the table is implemented and empty" are different
/// answers with different consequences; see [`WalkStop::is_unsupported`].
async fn walk_subtree<T, F>(
    session: &mut T,
    ip: IpAddr,
    base_oid_str: &str,
    mut on_entry: F,
) -> Result<WalkStop>
where
    T: SnmpWalkTransport,
    F: FnMut(&[u64], &Value),
{
    let base_parts: Vec<u64> = base_oid_str
        .split('.')
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse().ok())
        .collect();

    let mut current_parts = base_parts.clone();
    let mut count = 0usize;
    let mut use_bulk = true;
    let mut stop = WalkStop::EndOfSubtree;
    let mut stop_detail: Option<String> = None;
    let mut desync_retries = 0u8;
    // Every in-subtree OID already handed to `on_entry`. This is what tells the two devices that
    // used to look identical apart: an OID below where we asked from is the GH #674 firmware bug
    // when it names a row we have not seen, and an agent going in circles when it does not.
    // Bounded by `MAX_WALK_ENTRIES` because nothing is inserted without also counting.
    let mut seen: HashSet<Vec<u64>> = HashSet::new();
    // The highest in-subtree OID accepted so far. The staleness test below has to compare against
    // this rather than the cursor: the cursor now follows the agent's own order and may sit below
    // rows already collected, and comparing against it would let a genuinely stale response pass.
    let mut high_water = base_parts.clone();

    'walk: loop {
        if count >= MAX_WALK_ENTRIES {
            stop = WalkStop::EntryCap;
            break;
        }

        let varbinds = if use_bulk {
            match session
                .walk_getbulk(&current_parts, BULK_MAX_REPETITIONS)
                .await
            {
                Ok(WalkPage::Varbinds(v)) => v,
                Ok(WalkPage::BulkUnsupported) => {
                    // Agent rejected getbulk (e.g. v1) — retry from the same OID with
                    // getnext and stay on getnext for the rest of this walk.
                    use_bulk = false;
                    continue 'walk;
                }
                Err(e) if is_desync(&e) && desync_retries < MAX_DESYNC_RETRIES => {
                    desync_retries += 1;
                    debug!(
                        ip = %ip,
                        base = base_oid_str,
                        attempt = desync_retries,
                        error = %e,
                        "Re-issuing after reading a stale answer"
                    );
                    continue 'walk;
                }
                Err(e) => {
                    stop = WalkStop::Transport;
                    stop_detail = Some(e.to_string());
                    break;
                }
            }
        } else {
            match session.walk_getnext(&current_parts).await {
                Ok(v) => v,
                Err(e) if is_desync(&e) && desync_retries < MAX_DESYNC_RETRIES => {
                    desync_retries += 1;
                    debug!(
                        ip = %ip,
                        base = base_oid_str,
                        attempt = desync_retries,
                        error = %e,
                        "Re-issuing after reading a stale answer"
                    );
                    continue 'walk;
                }
                Err(e) => {
                    stop = WalkStop::Transport;
                    stop_detail = Some(e.to_string());
                    break;
                }
            }
        };

        // Empty response mid-walk is abnormal (getbulk) or an exhausted column
        // (getnext) — treat as partial either way.
        if varbinds.is_empty() {
            stop = WalkStop::EmptyResponse;
            break;
        }

        // Process the response, remembering the last in-subtree OID to continue from.
        let mut next_parts: Option<Vec<u64>> = None;
        let mut done = false;
        // Set when the agent answered with an OID belonging to some other question. Re-asking is
        // worth a try before giving up on the column.
        let mut retry_page = false;
        // Rows on this page the walk had not already collected. A page that contributes none is
        // the agent repeating itself, which is the one shape that cannot terminate on its own.
        let mut page_new = 0usize;
        for (resp_parts, value) in varbinds {
            if matches!(
                value,
                Value::EndOfMibView | Value::NoSuchObject | Value::NoSuchInstance
            ) {
                stop = WalkStop::EndOfMibView;
                done = true;
                break;
            }
            if resp_parts.len() <= base_parts.len() || !resp_parts.starts_with(&base_parts) {
                // Out of the subtree. That is the natural end of a column *if* the agent moved
                // forward past it — a walk always advances. An OID that doesn't exceed where we
                // asked from is not a continuation of this walk at all (a stale response left
                // over from a cancelled request reads exactly like this), and calling it a
                // natural end would report a column that stopped early as authoritative, which
                // then re-enables the server-side prune #649 exists to suppress.
                if resp_parts <= high_water {
                    stop_detail = Some(format!("responded with {resp_parts:?}"));
                    stop = WalkStop::StaleResponse;
                    // Retryable for the same reason a request-id mismatch is: the answer belongs
                    // to an earlier question and has now been consumed, so re-asking gets a fresh
                    // one. Unlike that case there is no transport error — the response was valid
                    // and carried the wrong OID, which is what a forking `pass` handler under
                    // load produces.
                    retry_page = true;
                } else {
                    stop = WalkStop::EndOfSubtree;
                }
                done = true;
                break;
            }
            // In the subtree, so this is a row of the table being walked — whether or not it
            // ascends. Firmware that stores a table unsorted serves real rows in a real order
            // that simply is not numeric (GH #674); refusing them read part of the reporter's
            // switch and reported the rest as absent. Identity, not ordering, is what separates
            // that from an agent looping: a row already collected is a repeat and is dropped,
            // which also keeps a re-asked page from emitting its rows twice.
            if seen.insert(resp_parts.clone()) {
                if resp_parts > high_water {
                    high_water.clone_from(&resp_parts);
                }
                on_entry(&resp_parts[base_parts.len()..], &value);
                count += 1;
                page_new += 1;
            }
            // Continue from where the agent left off in its own order, which is what lets the
            // rest of an out-of-order table be reached at all.
            next_parts = Some(resp_parts);
            if count >= MAX_WALK_ENTRIES {
                stop = WalkStop::EntryCap;
                done = true;
                break;
            }
        }
        if !done {
            match next_parts {
                Some(parts) => {
                    // The walk must keep making progress — but progress is new rows, not a
                    // larger OID. A device that answers with a tail OID that doesn't
                    // lexicographically exceed the one we asked from (observed on Ubiquiti
                    // bridge-FDB) would otherwise have us re-request the same page until
                    // MAX_WALK_ENTRIES or the integration timeout; it still does, because its
                    // second identical page contributes nothing new. Testing the tail OID
                    // instead used to catch out-of-order firmware in the same net (#674),
                    // which had us discard rows that were there for the asking.
                    if page_new == 0 {
                        stop_detail = Some(format!("responded with {parts:?}"));
                        stop = WalkStop::NonAdvancingOid;
                        retry_page = true;
                        done = true;
                    } else {
                        current_parts = parts;
                    }
                }
                None => {
                    stop = WalkStop::EmptyResponse;
                    done = true;
                }
            }
        }

        // Both wrong-OID shapes converge here — the one detected inside the page and the one
        // detected on the tail — so a retry covers each.
        if retry_page && desync_retries < MAX_DESYNC_RETRIES {
            desync_retries += 1;
            debug!(
                ip = %ip,
                base = base_oid_str,
                attempt = desync_retries,
                ?stop,
                detail = stop_detail.as_deref().unwrap_or(""),
                "Re-asking after an answer that belonged to another request"
            );
            // Re-asking cannot duplicate rows, because `seen` drops any the callback already
            // took. It used to be able to: the wrong-OID varbind is rejected before the
            // callback, but the in-subtree ones ahead of it on the same page were not, and the
            // cursor had not moved — so a re-ask re-delivered them, pushing duplicate VLANs and
            // duplicate per-port memberships into the collectors that append rather than key.
            stop = WalkStop::EndOfSubtree;
            stop_detail = None;
            continue 'walk;
        }
        // Retries under GETBULK are exhausted and the agent is still answering with an OID
        // that doesn't advance past what we asked from. Some devices (observed: Cisco IOS-XE,
        // SNMPv3 request scoped to a named VLAN context) accept a GETBULK request without
        // rejecting it at the protocol level, but answer every repetition with the base OID
        // itself instead of advancing — indistinguishable from BulkUnsupported by response
        // shape alone, only by this exhausted-retry pattern. Falling back to GETNEXT, the same
        // escape hatch used when an agent rejects GETBULK outright, recovers the walk instead
        // of abandoning it with zero rows.
        if retry_page && use_bulk {
            debug!(
                ip = %ip,
                base = base_oid_str,
                "GETBULK retries exhausted with a non-advancing response; falling back to GETNEXT"
            );
            use_bulk = false;
            desync_retries = 0;
            stop = WalkStop::EndOfSubtree;
            stop_detail = None;
            continue 'walk;
        }
        if done {
            break;
        }
    }

    // A truncated column is why interfaces and neighbours go missing, and the reason is otherwise
    // invisible — a timeout and a session reading stale answers produce identical data. Kept at
    // debug rather than info: truncation is common enough on a busy agent to be noise at info
    // (the SNMP simulator alone produces several per scan), and the operator-facing signal is
    // already the session warning. This is the follow-up detail for when that warning needs
    // explaining. A clean walk stays silent either way.
    if stop.is_truncation() {
        // `ip` is not decoration. This is the only line that says *why* a column came up
        // short, and without the address it cannot be tied to a device — an operator
        // grepping their daemon log for the switch named in the scan warning filtered out
        // every one of these, which is what made a Ubiquiti bridge-FDB failure take two
        // rounds of logs to narrow. Threading it as a parameter rather than relying on an
        // enclosing span means a new walk cannot be added without supplying it.
        debug!(
            ip = %ip,
            base = base_oid_str,
            ?stop,
            detail = stop_detail.as_deref().unwrap_or(""),
            entries = count,
            "SNMP walk truncated"
        );
    }

    Ok(stop)
}

/// Query system MIB information from a device
pub async fn query_system_info(
    session: &mut Box<snmp2::AsyncSession>,
    ip: IpAddr,
) -> Result<SystemInfo> {
    let mut info = SystemInfo::default();

    // Query each system OID
    let oids_to_query = [
        (oids::system::SYS_DESCR, "sysDescr"),
        (oids::system::SYS_OBJECT_ID, "sysObjectID"),
        (oids::system::SYS_NAME, "sysName"),
        (oids::system::SYS_LOCATION, "sysLocation"),
        (oids::system::SYS_CONTACT, "sysContact"),
        (oids::system::SYS_UPTIME, "sysUpTime"),
    ];

    for (oid_str, name) in oids_to_query {
        let oid = match parse_oid(oid_str) {
            Ok(o) => o,
            Err(e) => {
                warn!("Failed to parse OID {}: {}", oid_str, e);
                continue;
            }
        };

        match timeout(SNMP_TIMEOUT, session.get(&oid)).await {
            Ok(Ok(mut response)) => {
                if let Some((resp_oid, value)) = response.varbinds.next() {
                    trace!("SNMP {} from {}: {:?} = {:?}", name, ip, resp_oid, value);
                    match name {
                        "sysDescr" => info.sys_descr = value_to_string(&value),
                        "sysObjectID" => info.sys_object_id = value_to_string(&value),
                        "sysName" => info.sys_name = value_to_string(&value),
                        "sysLocation" => info.sys_location = value_to_string(&value),
                        "sysContact" => info.sys_contact = value_to_string(&value),
                        "sysUpTime" => info.sys_uptime = value_to_u64(&value),
                        _ => {}
                    }
                }
            }
            Ok(Err(e)) => {
                debug!("SNMP GET {} failed from {}: {:?}", name, ip, e);
            }
            Err(_) => {
                debug!("SNMP GET {} timeout from {}", name, ip);
            }
        }
    }

    Ok(info)
}

/// Records from a multi-column SNMP walk, plus whether the walk actually saw everything.
///
/// Absent data is ambiguous on its own: "this device has no neighbour on that port" and "we failed
/// to read it" are both an empty record, and they call for opposite responses server-side — clear
/// the stored value, or keep it. Only the daemon can tell them apart, so the answer travels with
/// the data.
///
/// `Default` is deliberately `complete: false`. These queries run under `query_or_default`, so a
/// whole-query timeout yields the default — and an empty result from a query that never finished
/// must never be mistaken for a device authoritatively reporting nothing.
#[derive(Debug)]
pub struct SnmpCollection<T> {
    pub records: T,
    pub complete: bool,
    /// The agent does not implement this MIB at all — it answered `noSuchObject` rather than
    /// walking past the end of a table it has.
    ///
    /// A third state is needed because `complete: true` with no records is the daemon telling the
    /// server "this device authoritatively has nothing here", which the server acts on by
    /// clearing what it holds. That is right for a switch whose last LLDP neighbour went away and
    /// wrong for one that has no LLDP-MIB: on a Ubiquiti USW-Pro-Max, `1.0.8802.1.1.2.1.4.1`
    /// returns `No Such Object`, so an SNMP pass would erase the neighbours the UniFi controller
    /// integration had just written for the same switch — the two run in the same scan, in no
    /// fixed order, so the data would come and go between scans.
    ///
    /// Computed for the neighbour tables (LLDP, CDP), which are the columns another integration
    /// also writes and so the only ones where overwriting with an empty result destroys data.
    /// Left `false` elsewhere, where nothing consumes it.
    pub unsupported: bool,
    /// Why it came up short, for the operator-facing warning.
    ///
    /// Separate from `unsupported`, which gates a *data* decision (may this overwrite what the
    /// server holds?) rather than a reporting one. They agree where both are set; keeping them
    /// apart means a change to how something reads cannot silently change what is stored.
    pub reason: Option<ShortfallReason>,
    /// Rows the walk *read* and then had to throw away as unusable.
    ///
    /// Distinct from every other field here, which describe rows that were never read. A record
    /// the agent served but that is missing a mandatory identifier is a fault in the device's
    /// data, not in the read, and no rescan fixes it — so it needs saying separately or it
    /// reads to an operator as a transient (GH #668).
    ///
    /// Set by both neighbour tables: LLDP discards a record with no chassis ID, CDP one with no
    /// device id, for the same reason in both cases.
    pub discarded: usize,
    /// What accounts for most of `discarded`, or `None` when nothing was discarded.
    ///
    /// The count alone cannot say whether a rescan will help, and the warning built from it
    /// asserted that it never would — true of a device serving malformed rows, false of a column
    /// that stopped early, and the two were indistinguishable to the operator (GH #668).
    pub discard_reason: Option<MalformedNeighbourReason>,
}

impl<T: Default> SnmpCollection<T> {
    /// A collection the caller had no reason to attempt.
    ///
    /// Distinct from [`Default`], which means a query that ran and failed. Nothing was asked, so
    /// there is no shortfall to report and no reason to name — reporting one would put a warning
    /// on every device that simply had no neighbours to place.
    pub fn skipped() -> Self {
        Self {
            records: T::default(),
            complete: true,
            unsupported: false,
            reason: None,
            discarded: 0,
            discard_reason: None,
        }
    }
}

impl<T> SnmpCollection<T> {
    /// The ordinary outcome of a multi-column walk: the records, plus whether every column
    /// finished and why the first one that didn't stopped.
    ///
    /// `unsupported` and the discard fields stay at their neutral values — a query that discards
    /// rows, or that can tell "no such MIB" from "implemented and empty", sets them itself.
    fn from_walk(records: T, shortfall: Shortfall) -> Self {
        Self {
            records,
            complete: shortfall.complete,
            unsupported: false,
            reason: shortfall.reason,
            discarded: 0,
            discard_reason: None,
        }
    }
}

impl<T: Default> Default for SnmpCollection<T> {
    fn default() -> Self {
        Self {
            records: T::default(),
            complete: false,
            unsupported: false,
            discarded: 0,
            discard_reason: None,
            // `query_or_default` produces this when a whole query timed out or errored, and it
            // genuinely cannot say more — the future was dropped before it could report.
            reason: Some(ShortfallReason::NoAnswer),
        }
    }
}

/// The outcome of walking the ifTable/ifXTable columns.
///
/// Two independent notions of "complete", because they answer different questions and only one of
/// them may gate a destructive operation. `ifIndex` is the table's index column: it alone decides
/// *which* interfaces exist. The other ten carry attributes of interfaces already known.
///
/// Collapsing both into one flag (as this used to) meant a timed-out `ifDescr` read blocked the
/// server-side prune — so stale interfaces lingered on any device with one flaky column — and
/// raised an operator warning about missing interfaces when none were missing.
#[derive(Default)]
pub struct IfTableWalk {
    pub entries: Vec<IfTableEntry>,
    /// Every interface the device listed is present. The set is authoritative, so the server may
    /// prune interfaces absent from it (#649). False whenever the `ifIndex` column itself was cut
    /// short, or a column answered for an interface the device never listed.
    pub set_complete: bool,
    /// Every attribute column also walked to its end. False means some descriptions, speeds or
    /// aliases may be blank — a cosmetic gap, never a reason to withhold pruning.
    pub attributes_complete: bool,
}

// `Default` is the hard-failure outcome (`query_or_default`): no entries, and neither flag set,
// so a walk that never ran can never be mistaken for an authoritative one.

/// Why a column walk stopped.
///
/// Only the first two are a genuine end; the rest are truncation, and telling them apart is the
/// whole diagnostic. "The device is slow" (`Timeout`) and "this session is reading answers to
/// questions it already gave up on" (`SessionDesync`) look identical in the data — both just
/// produce a short column — but they call for completely different responses.
#[derive(Debug, Clone, Copy)]
enum WalkStop {
    /// Responses moved past the requested subtree — the column is finished.
    EndOfSubtree,
    /// Agent signalled end-of-MIB / no-such-object.
    EndOfMibView,
    /// Hit `MAX_WALK_ENTRIES`.
    EntryCap,
    /// getbulk/getnext returned an error. The message distinguishes a timeout from a
    /// request-id or community mismatch.
    Transport,
    /// Agent answered with no varbinds at all mid-walk.
    EmptyResponse,
    /// Agent answered with an OID that did not advance — it would loop for ever.
    NonAdvancingOid,
    /// Left the subtree without advancing: not this walk's continuation at all.
    StaleResponse,
}

impl From<WalkStop> for Option<ShortfallReason> {
    /// Collapse the walk's own vocabulary into the four things an operator can act on
    /// differently. The distinctions dropped here (`EmptyResponse` vs `Transport`) are
    /// diagnostic detail, already in the truncation log with the host address.
    fn from(stop: WalkStop) -> Self {
        match stop {
            WalkStop::EndOfSubtree => None,
            WalkStop::EndOfMibView => Some(ShortfallReason::Unsupported),
            WalkStop::EntryCap => Some(ShortfallReason::EntryCap {
                limit: MAX_WALK_ENTRIES,
            }),
            WalkStop::NonAdvancingOid | WalkStop::StaleResponse => {
                Some(ShortfallReason::Desynchronised)
            }
            WalkStop::Transport | WalkStop::EmptyResponse => Some(ShortfallReason::NoAnswer),
        }
    }
}

impl WalkStop {
    fn is_truncation(self) -> bool {
        !matches!(self, Self::EndOfSubtree | Self::EndOfMibView)
    }

    /// The walk reached the column's end and read everything the agent has.
    fn is_complete(self) -> bool {
        !self.is_truncation()
    }

    /// The agent answered "I do not have this OID" rather than walking past the end of a table
    /// it implements.
    ///
    /// These are different answers and the difference matters: an implemented-but-empty table
    /// walks forward out of its own subtree ([`Self::EndOfSubtree`]), while an unimplemented MIB
    /// returns `noSuchObject` / `endOfMibView` at the first request ([`Self::EndOfMibView`]). Both
    /// yield zero rows, and only the first is a device authoritatively reporting "nothing here".
    fn is_unsupported(self) -> bool {
        matches!(self, Self::EndOfMibView)
    }
}

/// What a multi-column query managed across all its columns.
///
/// Replaces a bare `&mut bool`: the flag alone said *that* something fell short and the reason
/// stopped at the walk, so the operator-facing line had to guess — it claimed a query "usually
/// timed out" whether it had hit our entry cap, been answered out of step, or found a MIB the
/// device does not implement.
#[derive(Debug, Clone, Copy)]
pub struct Shortfall {
    pub complete: bool,
    pub reason: Option<ShortfallReason>,
}

impl Default for Shortfall {
    fn default() -> Self {
        Self {
            complete: true,
            reason: None,
        }
    }
}

impl Shortfall {
    /// Fold in one column's stop.
    ///
    /// First reason wins. Columns are walked in order and a session that has gone wrong tends to
    /// stay wrong, so the first failure is the one that explains the rest — a later `NoAnswer`
    /// on a session already desynchronised is a consequence, not a second finding.
    fn record(&mut self, stop: WalkStop) {
        if stop.is_complete() {
            return;
        }
        self.complete = false;
        if self.reason.is_none() {
            self.reason = Option::<ShortfallReason>::from(stop);
        }
    }
}

/// Walk one column, folding its outcome into `shortfall`.
///
/// Every multi-column query needs this and none of them had it: `walk_subtree` never returns
/// `Err`, so the `?` these call sites used was dead code and a truncated column was invisible.
async fn walk_column<T, F>(
    session: &mut T,
    ip: IpAddr,
    base_oid_str: &str,
    shortfall: &mut Shortfall,
    on_entry: F,
) -> WalkStop
where
    T: SnmpWalkTransport,
    F: FnMut(&[u64], &Value),
{
    let stop = walk_subtree(session, ip, base_oid_str, on_entry)
        .await
        .unwrap_or(WalkStop::Transport);
    shortfall.record(stop);
    stop
}

/// Walk the ifTable/ifXTable columns.
///
/// See [`IfTableWalk`] for what the two completeness flags mean and why they are separate.
pub async fn walk_if_table<T: SnmpWalkTransport>(
    session: &mut T,
    ip: IpAddr,
) -> Result<IfTableWalk> {
    let mut entries: HashMap<i32, IfTableEntry> = HashMap::new();
    // Cleared to false the moment any column walk is cut short (error/timeout/limit).
    let mut shortfall = Shortfall::default();
    // Whether the index column specifically survived. `None` until it has been walked.
    let mut index_column_complete: Option<bool> = None;

    // Define the columns we want to walk
    let columns = [
        (oids::if_mib::columns::IF_INDEX, "ifIndex"),
        (oids::if_mib::columns::IF_DESCR, "ifDescr"),
        (oids::if_mib::columns::IF_TYPE, "ifType"),
        (oids::if_mib::columns::IF_MTU, "ifMtu"),
        (oids::if_mib::columns::IF_SPEED, "ifSpeed"),
        (oids::if_mib::columns::IF_PHYS_ADDRESS, "ifPhysAddress"),
        (oids::if_mib::columns::IF_ADMIN_STATUS, "ifAdminStatus"),
        (oids::if_mib::columns::IF_OPER_STATUS, "ifOperStatus"),
        (oids::if_mib::if_x_table::IF_NAME, "ifName"),
        (oids::if_mib::if_x_table::IF_HIGH_SPEED, "ifHighSpeed"),
        (oids::if_mib::if_x_table::IF_ALIAS, "ifAlias"),
    ];

    // ifIndex is walked first and is the table's index column, so once it has returned a
    // non-empty set every later column must land inside it. A row appearing only in a later
    // column is not an interface this device reported — it is a response that doesn't belong to
    // this walk — and minting an interface from it is how a foreign port ended up on a switch.
    // Only trusted when the ifIndex column itself completed; a device that doesn't serve it at
    // all still gets the old permissive behaviour.
    let mut known_if_indexes: Option<HashSet<i32>> = None;
    let mut foreign_rows = 0usize;

    // Walk each column. ifTable/ifXTable are indexed by a single sub-id (ifIndex).
    for (base_oid_str, column_name) in columns {
        let known = known_if_indexes.clone();
        let mut column_indexes: HashSet<i32> = HashSet::new();
        let mut column_foreign = 0usize;
        let walked = walk_subtree(session, ip, base_oid_str, |suffix, value| {
            let Some(&if_index_u64) = suffix.last() else {
                return;
            };
            let if_index = if_index_u64 as i32;
            column_indexes.insert(if_index);
            if let Some(known) = &known
                && !known.contains(&if_index)
            {
                column_foreign += 1;
                return;
            }
            let entry = entries.entry(if_index).or_insert_with(|| IfTableEntry {
                if_index,
                if_descr: None,
                if_type: None,
                if_mtu: None,
                if_speed: None,
                if_phys_address: None,
                if_admin_status: None,
                if_oper_status: None,
                if_name: None,
                if_alias: None,
            });
            match column_name {
                "ifIndex" => {} // already set above
                "ifDescr" => entry.if_descr = value_to_string(value),
                "ifType" => entry.if_type = value_to_i32(value),
                "ifMtu" => entry.if_mtu = value_to_i32(value),
                "ifSpeed" => {
                    // Only set if ifHighSpeed not already set
                    if entry.if_speed.is_none() {
                        entry.if_speed = value_to_u64(value);
                    }
                }
                "ifPhysAddress" => entry.if_phys_address = value_to_mac(value),
                "ifAdminStatus" => entry.if_admin_status = value_to_i32(value),
                "ifOperStatus" => entry.if_oper_status = value_to_i32(value),
                "ifName" => entry.if_name = value_to_string(value),
                "ifHighSpeed" => {
                    // ifHighSpeed is in Mbps, convert to bps for consistency
                    if let Some(mbps) = value_to_u64(value) {
                        entry.if_speed = Some(mbps * 1_000_000);
                    }
                }
                "ifAlias" => entry.if_alias = value_to_string(value),
                _ => {}
            }
        })
        .await
        .map(WalkStop::is_complete)
        .unwrap_or(false);

        // A column cut short (timeout/error/limit) means this is NOT an authoritative
        // full ifTable — the server must not prune stale interfaces against it (#649).
        if !walked {
            shortfall.complete = false;
        }

        if column_name == "ifIndex" {
            index_column_complete = Some(walked);
            // A column cut short still names the indexes it *did* return, and a row outside that
            // set is not an interface this device listed — truncated or not. Only a column that
            // returned nothing leaves no basis to judge, and that is the sole case that falls back
            // to accepting whatever the other columns mint. Requiring the column to have finished
            // let a foreign ifIndex through on exactly the scan where the guard was needed most.
            if !column_indexes.is_empty() {
                known_if_indexes = Some(column_indexes);
            }
        }

        if column_foreign > 0 {
            // Something answered for an interface this device never listed. Whatever the cause,
            // what we hold is not a faithful copy of its ifTable.
            foreign_rows += column_foreign;
            shortfall.complete = false;
            tracing::warn!(
                ip = %ip,
                column = column_name,
                rows = column_foreign,
                "SNMP ifTable column returned rows for unknown ifIndexes; discarding them and \
                 marking the walk partial"
            );
        }
    }

    let mut result: Vec<IfTableEntry> = entries.into_values().collect();
    result.sort_by_key(|e| e.if_index);

    // The ifTable keeps its own two-flag model (`set_complete` / `attributes_complete`) rather
    // than reporting a `ShortfallReason`: a truncated interface *set* and a truncated attribute
    // *column* mean different things to the server, and only the first may gate pruning. The
    // accumulator is used here purely for the attribute-column flag.
    let complete = shortfall.complete;

    // A foreign row means something answered for an interface this device never listed, so the
    // set itself is suspect — not just its attributes.
    let set_complete = match index_column_complete {
        // The index column decides membership, so its own completeness is the set's.
        Some(true) => foreign_rows == 0,
        Some(false) => false,
        // A device that serves no index column at all gives us no independent read on membership;
        // fall back to requiring every column, which is what this did before the split.
        None => complete,
    };

    // `complete` distinguishes an authoritative full ifTable from a partial walk cut short by
    // timeout/error. The server prunes stale interfaces only on a complete walk (GH #649), so
    // surface it at debug level for self-hosted daemon-log triage (enable SCANOPY_LOG_LEVEL=debug).
    tracing::debug!(
        ip = %ip,
        if_count = result.len(),
        set_complete = set_complete,
        attributes_complete = complete,
        foreign_rows = foreign_rows,
        "SNMP ifTable walk finished"
    );
    // Diagnostic for issue #614 (high-ifIndex interfaces missing): log the full set of
    // collected ifIndex values, not just the count, so we can tell whether a high-ifIndex
    // switch (e.g. ifIndex 49153-49168) is dropped at walk time or later during ingestion.
    debug!(
        ip = %ip,
        if_indexes = ?result.iter().map(|e| e.if_index).collect::<Vec<_>>(),
        "SNMP ifTable walk ifIndex set"
    );

    Ok(IfTableWalk {
        entries: result,
        set_complete,
        attributes_complete: complete,
    })
}

/// Query LLDP remote table for neighbor information
pub async fn query_lldp_neighbors<T: SnmpWalkTransport>(
    session: &mut T,
    ip: IpAddr,
) -> Result<SnmpCollection<Vec<LldpNeighbor>>> {
    let mut neighbors: HashMap<(i32, i32), LldpNeighbor> = HashMap::new();
    let mut shortfall = Shortfall::default();

    // The two chassis columns get their own accumulators as well as folding into `shortfall`.
    //
    // A record missing its chassis ID is discarded below, and three unrelated things cause that:
    // one of these two columns stopping early, the agent answering them with a type we reject, or
    // rows existing in the later columns that these two never listed. The shared accumulator
    // cannot tell a chassis-column stop from a `remSysDesc` stop, which left `dropped=N` as the
    // only evidence and sent us asking customers to run snmpwalk by hand (GH #668). Same shape as
    // the management-address walk further down, for the same reason.
    let mut chassis_subtype_shortfall = Shortfall::default();
    let mut chassis_value_shortfall = Shortfall::default();

    // Keys the chassis columns actually listed. A key present in `neighbors` but absent here was
    // conjured by a later column alone — a ghost row, not a truncated read. `walk_if_table` has
    // the same guard in `known_if_indexes`; this table had none.
    let mut chassis_keys: HashSet<(i32, i32)> = HashSet::new();

    // Values rejected for being the wrong ASN.1 type, by the type the agent actually sent. A
    // count says something went wrong; the type says what, and the two point at different
    // remedies.
    let mut unexpected_subtype_type: Option<&'static str> = None;
    let mut unexpected_value_type: Option<&'static str> = None;

    // Rows whose OID index carried too few sub-identifiers to key at all. Counted rather than
    // skipped: this used to be a bare `return` and it is how an entire switch went missing in
    // silence (see the index comment below).
    let mut short_index = 0usize;

    // LLDP remote table uses a complex index: lldpRemTimeMark.lldpRemLocalPortNum.lldpRemIndex
    // We'll walk the columns and extract the local port from the OID

    let columns = [
        (
            oids::lldp::remote::entry::LLDP_REM_CHASSIS_ID_SUBTYPE,
            "remChassisIdSubtype",
        ),
        (
            oids::lldp::remote::entry::LLDP_REM_CHASSIS_ID,
            "remChassisId",
        ),
        (
            oids::lldp::remote::entry::LLDP_REM_PORT_ID_SUBTYPE,
            "remPortIdSubtype",
        ),
        (oids::lldp::remote::entry::LLDP_REM_PORT_ID, "remPortId"),
        (oids::lldp::remote::entry::LLDP_REM_PORT_DESC, "remPortDesc"),
        (oids::lldp::remote::entry::LLDP_REM_SYS_NAME, "remSysName"),
        (oids::lldp::remote::entry::LLDP_REM_SYS_DESC, "remSysDesc"),
        // NOTE: lldpRemManAddr is intentionally NOT walked here. It lives in the
        // separate lldpRemManAddrTable whose index carries extra trailing sub-ids
        // (addrSubtype.addrLen.addr), so the 3-element index parse below does not
        // apply. It is resolved by walk_lldp_rem_man_addr() after this loop.
    ];

    // Every column answering "no such object" is how an agent says it has no LLDP-MIB, as
    // opposed to walking past the end of a table it implements but has no neighbours in.
    let mut all_columns_unsupported = true;

    for (base_oid_str, column_name) in columns {
        // lldpRemEntry index: timeMark.localPortNum.remIndex
        let stop = walk_column(
            session,
            ip,
            base_oid_str,
            &mut shortfall,
            |suffix, value| {
                // `lldpRemEntry` is indexed lldpRemTimeMark.lldpRemLocalPortNum.lldpRemIndex, and
                // not every firmware serves all three. A TP-Link TL-SX3016F omits the time mark
                // and indexes on the remaining two, confirmed by snmpwalk against the reporter's
                // switch (GH #668):
                //
                //   iso.0.8802.1.1.2.1.4.1.1.4.1.1 = INTEGER: 4
                //   iso.0.8802.1.1.2.1.4.1.1.5.1.1 = STRING: "00:AD:24:89:CC:F0"
                //
                // — three well-formed neighbours on local ports 1, 3 and 5, each remIndex 1.
                //
                // Read the pair off the end instead of assuming the time mark is there: the local
                // port and remote index are the final two sub-ids under either layout, so a
                // conformant three-element index parses exactly as before.
                //
                // The old `suffix.len() < 3` guard did not merely mis-parse these rows, it made
                // the device disappear without trace: no record was created, so nothing reached
                // the discard counters below, `complete` stayed true, and an empty result from a
                // switch with sixteen ports was then treated as authoritative — overwriting the
                // LLDP data the server held with NULL. It was the only failure here that produced
                // no warning of any kind.
                let Some((&rem_index, head)) = suffix.split_last() else {
                    short_index += 1;
                    return;
                };
                let Some(&local_port) = head.last() else {
                    short_index += 1;
                    return;
                };
                let local_port = local_port as i32;
                let rem_index = rem_index as i32;
                let neighbor =
                    neighbors
                        .entry((local_port, rem_index))
                        .or_insert_with(|| LldpNeighbor {
                            local_port_index: local_port,
                            remote_chassis_id_subtype: None,
                            remote_chassis_id_bytes: None,
                            remote_port_id_subtype: None,
                            remote_port_id_bytes: None,
                            remote_port_desc: None,
                            remote_sys_name: None,
                            remote_sys_desc: None,
                            remote_mgmt_addr: None,
                        });
                match column_name {
                    "remChassisIdSubtype" => {
                        chassis_keys.insert((local_port, rem_index));
                        match value_to_i32(value) {
                            Some(v) => neighbor.remote_chassis_id_subtype = Some(v as u8),
                            // Not a silent discard any more. An agent answering the subtype with
                            // a Null or an Opaque looks exactly like a walk that never reached
                            // this row, and only one of those is worth retrying.
                            None => {
                                unexpected_subtype_type.get_or_insert(value_type_name(value));
                            }
                        }
                    }
                    "remChassisId" => {
                        chassis_keys.insert((local_port, rem_index));
                        match value {
                            Value::OctetString(bytes) => {
                                neighbor.remote_chassis_id_bytes = Some(bytes.to_vec());
                            }
                            other => {
                                unexpected_value_type.get_or_insert(value_type_name(other));
                            }
                        }
                    }
                    "remPortIdSubtype" => {
                        neighbor.remote_port_id_subtype = value_to_i32(value).map(|v| v as u8)
                    }
                    "remPortId" => {
                        if let Value::OctetString(bytes) = value {
                            neighbor.remote_port_id_bytes = Some(bytes.to_vec());
                        }
                    }
                    "remPortDesc" => neighbor.remote_port_desc = value_to_string(value),
                    "remSysName" => neighbor.remote_sys_name = value_to_string(value),
                    "remSysDesc" => neighbor.remote_sys_desc = value_to_string(value),
                    _ => {}
                }
            },
        )
        .await;
        match column_name {
            "remChassisIdSubtype" => chassis_subtype_shortfall.record(stop),
            "remChassisId" => chassis_value_shortfall.record(stop),
            _ => {}
        }
        if !stop.is_unsupported() {
            all_columns_unsupported = false;
        }
    }

    // Resolve remote management addresses from the separate lldpRemManAddrTable.
    // Its index is timeMark.localPortNum.remIndex.addrSubtype.addrLen.addr, so the
    // address lives in the OID *index*, not the column value. We walk an accessible
    // column (lldpRemManAddrIfSubtype) and reconstruct the address from the index.
    let man_base_oid_str = oids::lldp::remote::entry::LLDP_REM_MAN_ADDR_IF_SUBTYPE;
    // Management address is optional enrichment; ignore walk errors (keeps the
    // neighbours already collected above).
    // Management address is optional enrichment, so it gets its own accumulator and its outcome
    // is not folded into the neighbours'.
    let mut mgmt = Shortfall::default();
    walk_column(
        session,
        ip,
        man_base_oid_str,
        &mut mgmt,
        |suffix, _value| {
            if let Some((local_port, rem_index, buf)) = split_lldp_man_addr_index(suffix)
                && let Some(addr) = parse_lldp_mgmt_addr(&buf)
                && let Some(neighbor) = neighbors.get_mut(&(local_port, rem_index))
            {
                neighbor.remote_mgmt_addr = Some(addr);
            }
        },
    )
    .await;
    // A missing management address never gates resolution (topology.rs matches on chassis/port
    // only), so a truncated walk here is not a reason to withhold the neighbours themselves.
    if !mgmt.complete {
        debug!(ip = %ip, "LLDP management-address walk was cut short");
    }

    // Per IEEE 802.1AB the chassis ID is a mandatory TLV, so a neighbour record without one is
    // malformed by construction — in practice, the tail of a cut-short chassis column while the
    // port-id and sys-name columns completed. Emitting it would overwrite a good chassis ID with
    // NULL, and a row with no chassis ID is excluded from L2 resolution entirely, so it could
    // never recover. Drop it and report the walk as partial instead.
    let before = neighbors.len();
    // Classified as we filter, because "14 were dropped" is not a diagnosis. Each counter below
    // has a different remedy — a truncated column is worth a rescan, an agent answering with the
    // wrong type never will be, and a ghost row is neither.
    let mut ghost_rows = 0usize;
    let mut missing_subtype = 0usize;
    let mut missing_value = 0usize;
    // Rows the chassis columns *did* list and that still arrived without a usable chassis ID.
    // Counted per row rather than as `missing_subtype + missing_value`, which double-counts a row
    // that lost both halves and would then outweigh the other causes for no reason.
    let mut missing_chassis = 0usize;
    let result: Vec<LldpNeighbor> = neighbors
        .into_iter()
        .filter(|(key, n)| {
            let has_subtype = n.remote_chassis_id_subtype.is_some();
            let has_value = n.remote_chassis_id_bytes.is_some();
            if has_subtype && has_value {
                return true;
            }
            if !chassis_keys.contains(key) {
                // Neither chassis column ever listed this (localPortNum, remIndex). A later
                // column invented it, so there was never a chassis ID to lose.
                ghost_rows += 1;
            } else {
                missing_chassis += 1;
                if !has_subtype {
                    missing_subtype += 1;
                }
                if !has_value {
                    missing_value += 1;
                }
            }
            false
        })
        .map(|(_, n)| n)
        .collect();
    // Rows lost before they could be keyed never reached `neighbors`, so they are not in
    // `before - result.len()`. They are still records the device served and we could not use.
    let discarded = (before - result.len()) + short_index;
    let discard_reason = dominant_discard_reason(
        ghost_rows,
        missing_chassis,
        short_index,
        unexpected_subtype_type.is_some() || unexpected_value_type.is_some(),
        !chassis_subtype_shortfall.complete || !chassis_value_shortfall.complete,
    );
    if discarded > 0 {
        shortfall.complete = false;
        warn!(
            ip = %ip,
            dropped = discarded,
            ghost_rows,
            missing_subtype,
            missing_value,
            short_index,
            unexpected_subtype_type,
            unexpected_value_type,
            subtype_walk = ?chassis_subtype_shortfall.reason,
            value_walk = ?chassis_value_shortfall.reason,
            reason = ?discard_reason,
            "LLDP neighbours missing the mandatory chassis ID; discarding them and marking the \
             walk partial"
        );
    }
    // Only when nothing was read: a device that answered with rows plainly has the MIB, whatever
    // the last column's stop reason was.
    let unsupported = all_columns_unsupported && result.is_empty();
    debug!(
        ip = %ip,
        neighbors = result.len(),
        complete = shortfall.complete,
        unsupported,
        "LLDP query finished"
    );

    Ok(SnmpCollection {
        discarded,
        discard_reason,
        records: result,
        complete: shortfall.complete,
        unsupported,
        reason: shortfall.reason,
    })
}

/// Split an `lldpRemManAddrTable` OID index into its neighbour key and management address.
///
/// The index is `timeMark.localPortNum.remIndex.addrSubtype.addrLen.addr`, and the firmware that
/// omits `lldpRemTimeMark` from `lldpRemTable` omits it here too, leaving a two-element neighbour
/// key instead of three. The two layouts are told apart by arithmetic rather than guessed: the
/// address length is declared inside the index, so only one prefix length makes it account for
/// exactly the sub-ids that follow. The conformant layout is tried first.
///
/// Returns `(localPortNum, remIndex, [ianaFamily, addr bytes...])` — the byte buffer
/// `parse_lldp_mgmt_addr` expects.
fn split_lldp_man_addr_index(suffix: &[u64]) -> Option<(i32, i32, Vec<u8>)> {
    for prefix in [3usize, 2] {
        if suffix.len() < prefix + 2 {
            continue;
        }
        let addr_len = suffix[prefix + 1] as usize;
        if addr_len == 0 || suffix.len() != prefix + 2 + addr_len {
            continue;
        }
        let mut buf = Vec::with_capacity(1 + addr_len);
        buf.push(suffix[prefix] as u8);
        buf.extend(suffix[prefix + 2..].iter().map(|&b| b as u8));
        return Some((suffix[prefix - 2] as i32, suffix[prefix - 1] as i32, buf));
    }
    None
}

/// The cause that explains most of what a device's LLDP walk threw away.
///
/// One device can hit several at once and the operator-facing warning has room for one sentence
/// per device, so the largest count wins — except for truncation, which is not a cause among
/// several. What the sentence must get right is whether a rescan is worth their time: only a
/// cut-short read recovers on its own, and telling someone to retry a switch whose firmware serves
/// malformed records wastes the one action they have.
///
/// Returns `None` when nothing was discarded, so a healthy walk carries no reason to report.
fn dominant_discard_reason(
    ghost_rows: usize,
    missing_chassis: usize,
    short_index: usize,
    wrong_type: bool,
    chassis_walk_cut_short: bool,
) -> Option<MalformedNeighbourReason> {
    if ghost_rows + missing_chassis + short_index == 0 {
        return None;
    }
    // Truncation overrides the counts rather than competing with them. A chassis column that
    // stopped early lists none of the rows past the stop, so its casualties are indistinguishable
    // from rows the column never had — they land in `ghost_rows` and would otherwise be reported
    // as a firmware defect no rescan can fix. That is the wrong advice for the case the comment
    // above the filter calls the common one, and truncation is the only positive evidence
    // available to tell them apart.
    if chassis_walk_cut_short {
        return Some(MalformedNeighbourReason::WalkCutShort);
    }
    // The read finished, so a row the chassis columns listed and left without a usable value is
    // something the device did. The recorded type says whether it answered wrongly or not at all.
    let missing_reason = if wrong_type {
        MalformedNeighbourReason::UnexpectedType
    } else {
        MalformedNeighbourReason::IncompleteRecords
    };
    [
        (missing_chassis, missing_reason),
        (ghost_rows, MalformedNeighbourReason::GhostRows),
        (short_index, MalformedNeighbourReason::UnreadableIndex),
    ]
    .into_iter()
    .filter(|(count, _)| *count > 0)
    // Strictly-greater keeps the first of a tie, so the order above is the tie-break and the
    // result does not depend on iteration order.
    .reduce(|best, next| if next.0 > best.0 { next } else { best })
    .map(|(_, reason)| reason)
}

/// Walk lldpLocPortTable, returning `lldpLocPortNum -> LldpLocalPort`.
///
/// The local-port index reported in `lldpRemTable` is an `lldpLocPortNum`, which on
/// some vendors (e.g. ExtremeXOS) is a separate namespace from `ifIndex`. This table
/// maps that number to a textual port id (`lldpLocPortId`), which the caller resolves
/// back to the real ifIndex. Returns an empty map if the device does not expose the
/// table (callers fall back to treating the local-port number as the ifIndex).
pub async fn query_lldp_local_ports<T: SnmpWalkTransport>(
    session: &mut T,
    ip: IpAddr,
) -> Result<SnmpCollection<HashMap<i32, LldpLocalPort>>> {
    let mut ports: HashMap<i32, LldpLocalPort> = HashMap::new();
    let mut shortfall = Shortfall::default();

    let columns = [
        (oids::lldp::local::LLDP_LOC_PORT_ID_SUBTYPE, "subtype"),
        (oids::lldp::local::LLDP_LOC_PORT_ID, "id"),
        (oids::lldp::local::LLDP_LOC_PORT_DESC, "desc"),
    ];

    for (base_oid_str, column_name) in columns {
        // Index is a single sub-id: lldpLocPortNum.
        walk_column(
            session,
            ip,
            base_oid_str,
            &mut shortfall,
            |suffix, value| {
                let Some(&local_port_num) = suffix.first() else {
                    return;
                };
                let entry = ports.entry(local_port_num as i32).or_default();
                match column_name {
                    "subtype" => entry.port_id_subtype = value_to_i32(value).map(|v| v as u8),
                    "id" => {
                        // Both readings of the same column, because the subtype decides which one
                        // is meaningful and the columns arrive in separate walks. A macAddress(3)
                        // port id is six raw octets, which is not text — reading it only as a
                        // string dropped it silently and left the port unresolvable.
                        //
                        // Reading every id as a MAC would misread a six-character port *name* as
                        // one (`canonical_mac` documents the trap). That is safe here only because
                        // the resolver consults this field on subtype 3 alone.
                        entry.port_id = value_to_string(value);
                        entry.port_id_mac = value_to_mac(value).or_else(|| {
                            // Firmware that renders the address as text rather than octets, the
                            // same quirk `LldpPortId::from_snmp` already absorbs on the remote side.
                            entry
                                .port_id
                                .as_deref()
                                .and_then(canonical_mac)
                                .and_then(|m| m.parse().ok())
                        });
                    }
                    "desc" => entry.port_desc = value_to_string(value),
                    _ => {}
                }
            },
        )
        .await;
    }

    debug!(
        "lldpLocPortTable from {} returned {} local ports",
        ip,
        ports.len()
    );
    Ok(SnmpCollection::from_walk(ports, shortfall))
}

/// Query ipAddrTable for IP address to ifIndex + subnet mask mappings.
/// Walks ipAdEntIfIndex and ipAdEntNetMask columns where the OID suffix
/// encodes the IP address as A.B.C.D.
pub async fn query_ip_addr_table<T: SnmpWalkTransport>(
    session: &mut T,
    ip: IpAddr,
) -> Result<SnmpCollection<HashMap<IpAddr, IpAddrEntry>>> {
    let mut if_index_map: HashMap<IpAddr, i32> = HashMap::new();
    let mut net_mask_map: HashMap<IpAddr, IpAddr> = HashMap::new();
    let mut shortfall = Shortfall::default();

    // Walk ipAdEntIfIndex — OID suffix encodes the IP address as A.B.C.D.
    walk_column(
        session,
        ip,
        oids::ip_mib::ip_addr_entry::IP_AD_ENT_IF_INDEX,
        &mut shortfall,
        |suffix, value| {
            if suffix.len() == 4
                && let Some(if_index) = value_to_i32(value)
            {
                let addr = IpAddr::from([
                    suffix[0] as u8,
                    suffix[1] as u8,
                    suffix[2] as u8,
                    suffix[3] as u8,
                ]);
                if_index_map.insert(addr, if_index);
            }
        },
    )
    .await;

    // Walk ipAdEntNetMask
    walk_column(
        session,
        ip,
        oids::ip_mib::ip_addr_entry::IP_AD_ENT_NET_MASK,
        &mut shortfall,
        |suffix, value| {
            if suffix.len() == 4
                && let Some(mask) = value_to_ip(value)
            {
                let addr = IpAddr::from([
                    suffix[0] as u8,
                    suffix[1] as u8,
                    suffix[2] as u8,
                    suffix[3] as u8,
                ]);
                net_mask_map.insert(addr, mask);
            }
        },
    )
    .await;

    // Combine ifIndex and netMask results
    let result: HashMap<IpAddr, IpAddrEntry> = if_index_map
        .into_iter()
        .map(|(addr, if_index)| {
            let net_mask = net_mask_map.get(&addr).copied();
            (addr, IpAddrEntry { if_index, net_mask })
        })
        .collect();

    debug!(
        "ipAddrTable walk from {} returned {} entries",
        ip,
        result.len()
    );

    Ok(SnmpCollection::from_walk(result, shortfall))
}

/// Query CDP cache table for neighbor information (Cisco devices)
pub async fn query_cdp_neighbors<T: SnmpWalkTransport>(
    session: &mut T,
    ip: IpAddr,
) -> Result<SnmpCollection<Vec<CdpNeighbor>>> {
    let mut neighbors: HashMap<(i32, i32), CdpNeighbor> = HashMap::new();
    let mut shortfall = Shortfall::default();

    let columns = [
        (oids::cdp::entry::CDP_CACHE_DEVICE_ID, "deviceId"),
        (oids::cdp::entry::CDP_CACHE_DEVICE_PORT, "devicePort"),
        (oids::cdp::entry::CDP_CACHE_PLATFORM, "platform"),
        (oids::cdp::entry::CDP_CACHE_ADDRESS, "address"),
    ];

    // See `query_lldp_neighbors`: the same distinction, for the same reason. CDP-MIB is a Cisco
    // enterprise MIB, so the overwhelming majority of devices answer `noSuchObject` for it.
    let mut all_columns_unsupported = true;

    for (base_oid_str, column_name) in columns {
        // CDP index: cdpCacheIfIndex.cdpCacheDeviceIndex
        let stop = walk_column(
            session,
            ip,
            base_oid_str,
            &mut shortfall,
            |suffix, value| {
                if suffix.len() < 2 {
                    return;
                }
                let if_index = suffix[0] as i32;
                let device_index = suffix[1] as i32;
                let neighbor = neighbors
                    .entry((if_index, device_index))
                    .or_insert_with(|| CdpNeighbor {
                        local_port_index: if_index,
                        remote_device_id: None,
                        remote_port_id: None,
                        remote_platform: None,
                        remote_address: None,
                    });
                match column_name {
                    "deviceId" => neighbor.remote_device_id = value_to_string(value),
                    "devicePort" => neighbor.remote_port_id = value_to_string(value),
                    "platform" => neighbor.remote_platform = value_to_string(value),
                    "address" => {
                        // CDP address is encoded as 4 bytes for IPv4
                        if let Value::OctetString(bytes) = value
                            && bytes.len() == 4
                        {
                            neighbor.remote_address =
                                Some(IpAddr::from([bytes[0], bytes[1], bytes[2], bytes[3]]));
                        }
                    }
                    _ => {}
                }
            },
        )
        .await;
        if !stop.is_unsupported() {
            all_columns_unsupported = false;
        }
    }

    // cdpCacheDeviceId is what L2 resolution matches on, so a record without one is the CDP
    // analogue of a chassis-less LLDP neighbour: unusable, and destructive if it overwrites.
    let before = neighbors.len();
    let result: Vec<CdpNeighbor> = neighbors
        .into_values()
        .filter(|n| n.remote_device_id.is_some())
        .collect();
    // CDP has no separate index column to compare against, so the walk's own outcome is the only
    // evidence of why the id is absent: a column that stopped early can recover on a rescan, and a
    // walk that ran to the end and still produced idless rows never will.
    let discard_reason = (result.len() != before).then(|| {
        if shortfall.reason.is_some() {
            MalformedNeighbourReason::WalkCutShort
        } else {
            MalformedNeighbourReason::GhostRows
        }
    });
    if result.len() != before {
        shortfall.complete = false;
        warn!(
            ip = %ip,
            dropped = before - result.len(),
            reason = ?discard_reason,
            "CDP neighbours missing a device id; discarding them and marking the walk partial"
        );
    }
    let unsupported = all_columns_unsupported && result.is_empty();
    debug!(
        ip = %ip,
        neighbors = result.len(),
        complete = shortfall.complete,
        unsupported,
        "CDP query finished"
    );

    Ok(SnmpCollection {
        discarded: before - result.len(),
        discard_reason,
        records: result,
        complete: shortfall.complete,
        unsupported,
        reason: shortfall.reason,
    })
}

/// Query ARP table (ipNetToMediaTable) for IP-to-MAC mappings.
/// Returns entries with ifIndex, MAC, and IP for each ARP cache entry.
pub async fn query_arp_table<T: SnmpWalkTransport>(
    session: &mut T,
    ip: IpAddr,
) -> Result<SnmpCollection<Vec<ArpEntry>>> {
    // We need to walk 4 columns: ifIndex, physAddress, netAddress, type
    // OID suffix format: ifIndex.A.B.C.D
    struct ArpEntryBuilder {
        if_index: Option<i32>,
        mac_address: Option<mac_address::MacAddress>,
        ip_address: Option<IpAddr>,
        entry_type: Option<i32>,
    }

    let mut entries: HashMap<String, ArpEntryBuilder> = HashMap::new();
    let mut shortfall = Shortfall::default();

    let columns = [
        (oids::arp::entry::IP_NET_TO_MEDIA_IF_INDEX, "ifIndex"),
        (
            oids::arp::entry::IP_NET_TO_MEDIA_PHYS_ADDRESS,
            "physAddress",
        ),
        (oids::arp::entry::IP_NET_TO_MEDIA_NET_ADDRESS, "netAddress"),
        (oids::arp::entry::IP_NET_TO_MEDIA_TYPE, "type"),
    ];

    for (base_oid_str, column_name) in columns {
        // OID suffix: ifIndex.A.B.C.D
        walk_column(
            session,
            ip,
            base_oid_str,
            &mut shortfall,
            |suffix, value| {
                if suffix.len() < 5 {
                    return;
                }
                let key = suffix
                    .iter()
                    .map(|v| v.to_string())
                    .collect::<Vec<_>>()
                    .join(".");
                let entry = entries.entry(key).or_insert_with(|| ArpEntryBuilder {
                    if_index: None,
                    mac_address: None,
                    ip_address: None,
                    entry_type: None,
                });
                match column_name {
                    "ifIndex" => entry.if_index = value_to_i32(value),
                    "physAddress" => entry.mac_address = value_to_mac(value),
                    "netAddress" => entry.ip_address = value_to_ip(value),
                    "type" => entry.entry_type = value_to_i32(value),
                    _ => {}
                }
            },
        )
        .await;
    }

    let rows_read = entries.len();

    // Filter out invalid entries (type==2) and entries missing required fields
    let result: Vec<ArpEntry> = entries
        .into_values()
        .filter_map(|e| {
            let entry_type = e.entry_type.unwrap_or(0);
            // Skip invalid entries (type 2)
            if entry_type == 2 {
                return None;
            }
            Some(ArpEntry {
                if_index: e.if_index?,
                mac_address: e.mac_address?,
                ip_address: e.ip_address?,
            })
        })
        .collect();

    // `rows_read` alongside the result is what makes an empty ARP table diagnosable. The entry is
    // a join across four columns and needs all of them, so a column that comes back empty drops
    // every row the others read — reported as "no ARP entries" from a device that answered
    // hundreds of them (GH #674). The two numbers together say which happened.
    debug!(
        ip = %ip,
        entries = result.len(),
        rows_read,
        complete = shortfall.complete,
        "ARP table walk finished"
    );

    Ok(SnmpCollection::from_walk(result, shortfall))
}

/// Query ENTITY-MIB entPhysicalTable for hardware inventory.
/// Returns the best-match physical entity (chassis > stack > module).
pub async fn query_entity_physical<T: SnmpWalkTransport>(
    session: &mut T,
    ip: IpAddr,
) -> Result<SnmpCollection<Option<DeviceInventory>>> {
    struct PhysicalEntry {
        description: Option<String>,
        class: Option<i32>,
        name: Option<String>,
        serial_number: Option<String>,
        manufacturer: Option<String>,
        model: Option<String>,
    }

    let mut entries: HashMap<i32, PhysicalEntry> = HashMap::new();
    let mut shortfall = Shortfall::default();

    let columns = [
        (oids::entity::entry::ENT_PHYSICAL_DESCR, "descr"),
        (oids::entity::entry::ENT_PHYSICAL_CLASS, "class"),
        (oids::entity::entry::ENT_PHYSICAL_NAME, "name"),
        (oids::entity::entry::ENT_PHYSICAL_SERIAL_NUM, "serialNum"),
        (oids::entity::entry::ENT_PHYSICAL_MFG_NAME, "mfgName"),
        (oids::entity::entry::ENT_PHYSICAL_MODEL_NAME, "modelName"),
    ];

    for (base_oid_str, column_name) in columns {
        // OID suffix is entPhysicalIndex (single integer).
        walk_column(
            session,
            ip,
            base_oid_str,
            &mut shortfall,
            |suffix, value| {
                let Some(&index_u64) = suffix.last() else {
                    return;
                };
                let entry = entries
                    .entry(index_u64 as i32)
                    .or_insert_with(|| PhysicalEntry {
                        description: None,
                        class: None,
                        name: None,
                        serial_number: None,
                        manufacturer: None,
                        model: None,
                    });
                match column_name {
                    "descr" => entry.description = value_to_string(value),
                    "class" => entry.class = value_to_i32(value),
                    "name" => entry.name = value_to_string(value),
                    "serialNum" => {
                        entry.serial_number = value_to_string(value).filter(|s| !s.is_empty())
                    }
                    "mfgName" => {
                        entry.manufacturer = value_to_string(value).filter(|s| !s.is_empty())
                    }
                    "modelName" => entry.model = value_to_string(value).filter(|s| !s.is_empty()),
                    _ => {}
                }
            },
        )
        .await;
    }

    // Select best match: prefer chassis (3), fallback to stack (11), then module (9)
    let best = entries
        .values()
        .find(|e| e.class == Some(3))
        .or_else(|| entries.values().find(|e| e.class == Some(11)))
        .or_else(|| entries.values().find(|e| e.class == Some(9)));

    let result = best.map(|e| DeviceInventory {
        description: e.description.clone().or_else(|| e.name.clone()),
        manufacturer: e.manufacturer.clone(),
        model: e.model.clone(),
        serial_number: e.serial_number.clone(),
    });

    debug!(
        "ENTITY-MIB query from {} returned {} physical entries, best match: {}",
        ip,
        entries.len(),
        result.is_some()
    );

    Ok(SnmpCollection::from_walk(result, shortfall))
}

/// Walk dot1dBasePortIfIndex to build bridge_port → ifIndex mapping.
///
/// This is the highest-leverage truncation in the file: both FDB and VLAN-membership collection
/// key everything off it, so a cut-short walk here silently empties both for the whole switch.
///
/// Walked **once per host** by the caller and handed to both consumers. It used to be walked
/// independently inside each of them, which on a device that answers this OID with silence
/// rather than `noSuchObject` — the Ubiquiti USW-Pro-Max does exactly this — paid the full
/// walk timeout twice per scan for a table that was never going to arrive.
pub async fn query_bridge_port_mapping<T: SnmpWalkTransport>(
    session: &mut T,
    ip: IpAddr,
) -> Result<SnmpCollection<HashMap<i32, i32>>> {
    let mut port_to_if_index: HashMap<i32, i32> = HashMap::new();
    let mut shortfall = Shortfall::default();
    // OID suffix is the bridge port number; value is the ifIndex.
    walk_column(
        session,
        ip,
        oids::bridge::DOT1D_BASE_PORT_IF_INDEX,
        &mut shortfall,
        |suffix, value| {
            if let Some(&port_u64) = suffix.last()
                && let Some(if_index) = value_to_i32(value)
            {
                port_to_if_index.insert(port_u64 as i32, if_index);
            }
        },
    )
    .await;

    Ok(SnmpCollection {
        records: port_to_if_index,
        complete: shortfall.complete,
        unsupported: false,
        reason: shortfall.reason,
        discarded: 0,
        discard_reason: None,
    })
}

/// In-progress FDB row assembled column-by-column across an SNMP walk, keyed by
/// its MAC. Shared by the legacy (dot1dTpFdbTable) and VLAN-aware (dot1qTpFdbTable)
/// collectors so their results can be merged by MAC.
#[derive(Default)]
struct FdbBuilder {
    mac_address: Option<mac_address::MacAddress>,
    port: Option<i32>,
    status: Option<i32>,
}

/// Query bridge FDB for MAC-to-port mappings, resolving bridge ports to ifIndex
/// values via dot1dBasePortIfIndex. Collects both the legacy `dot1dTpFdbTable`
/// (RFC 4188) and the VLAN-aware `dot1qTpFdbTable` (Q-BRIDGE, RFC 4363) — many
/// VLAN-aware switches (Aruba/HP ProCurve, etc.) populate only the latter and
/// leave the legacy table empty, so relying on dot1d alone silently produced no
/// L2 adjacency for them (GH #649).
pub async fn query_bridge_fdb<T: SnmpWalkTransport>(
    session: &mut T,
    ip: IpAddr,
    // Step 1 (`query_bridge_port_mapping`) is done by the caller and shared with
    // `query_port_vlan_membership`. Both FDB tables reference this same dot1dBasePort space.
    bridge_ports: &SnmpCollection<HashMap<i32, i32>>,
) -> Result<SnmpCollection<Vec<BridgeFdbEntry>>> {
    // Seeded from the shared bridge-port walk: when *that* failed, everything keyed by it
    // inherits the reason rather than inventing one of its own.
    let mut shortfall = Shortfall {
        complete: bridge_ports.complete,
        reason: bridge_ports.reason,
    };
    let port_to_if_index = &bridge_ports.records;

    // Step 2: Walk legacy dot1dTpFdbTable columns.
    let mut fdb_entries: HashMap<String, FdbBuilder> = HashMap::new();

    let columns = [
        (oids::bridge::fdb_entry::DOT1D_TP_FDB_ADDRESS, "address"),
        (oids::bridge::fdb_entry::DOT1D_TP_FDB_PORT, "port"),
        (oids::bridge::fdb_entry::DOT1D_TP_FDB_STATUS, "status"),
    ];

    for (base_oid_str, column_name) in columns {
        // OID suffix is a 6-octet MAC encoded as 6 sub-ids.
        walk_column(
            session,
            ip,
            base_oid_str,
            &mut shortfall,
            |suffix, value| {
                if suffix.len() != 6 {
                    return;
                }
                let key = suffix
                    .iter()
                    .map(|v| v.to_string())
                    .collect::<Vec<_>>()
                    .join(".");
                let entry = fdb_entries.entry(key).or_default();
                match column_name {
                    "address" => entry.mac_address = value_to_mac(value),
                    "port" => entry.port = value_to_i32(value),
                    "status" => entry.status = value_to_i32(value),
                    _ => {}
                }
            },
        )
        .await;
    }

    // Step 3: Merge in VLAN-aware Q-BRIDGE dot1qTpFdbTable entries. Legacy rows
    // win; Q-BRIDGE fills in MACs the legacy table didn't report (or all of them,
    // on switches that populate only the Q-BRIDGE table).
    let qbridge = walk_qbridge_fdb(session, ip).await.unwrap_or_default();
    if !qbridge.complete {
        shortfall.complete = false;
    }
    let qbridge = qbridge.records;
    for (key, builder) in qbridge {
        fdb_entries.entry(key).or_insert(builder);
    }

    // Filter: keep learned (3) and self (5), resolve bridge port to ifIndex
    let result: Vec<BridgeFdbEntry> = fdb_entries
        .into_values()
        .filter_map(|e| {
            let status = e.status.unwrap_or(0);
            if status != 3 && status != 5 {
                return None;
            }
            let bridge_port = e.port?;
            Some(BridgeFdbEntry {
                mac_address: e.mac_address?,
                bridge_port,
                if_index: port_to_if_index.get(&bridge_port).copied(),
                status,
            })
        })
        .collect();

    tracing::debug!(
        ip = %ip,
        entries = result.len(),
        port_mappings = port_to_if_index.len(),
        complete = shortfall.complete,
        "Bridge FDB walk finished"
    );

    Ok(SnmpCollection {
        records: result,
        complete: shortfall.complete,
        unsupported: false,
        reason: shortfall.reason,
        discarded: 0,
        discard_reason: None,
    })
}

/// Walk the VLAN-aware Q-BRIDGE FDB (`dot1qTpFdbTable`, RFC 4363) for MAC→port
/// mappings, keyed by MAC so results merge with the legacy `dot1dTpFdbTable`.
///
/// Unlike the legacy table, the MAC lives in the table INDEX
/// (`dot1qFdbId` + 6 MAC octets), not a column, so it's derived from the OID
/// suffix. Ports are `dot1dBasePort` numbers, resolved by the caller against the
/// same `dot1dBasePortIfIndex` map. VLAN-aware switches (Aruba/HP ProCurve, etc.)
/// often populate only this table (GH #649).
async fn walk_qbridge_fdb<T: SnmpWalkTransport>(
    session: &mut T,
    ip: IpAddr,
) -> Result<SnmpCollection<HashMap<String, FdbBuilder>>> {
    let mut entries: HashMap<String, FdbBuilder> = HashMap::new();
    let mut shortfall = Shortfall::default();

    let columns = [
        (oids::bridge::q_fdb_entry::DOT1Q_TP_FDB_PORT, "port"),
        (oids::bridge::q_fdb_entry::DOT1Q_TP_FDB_STATUS, "status"),
    ];

    for (base_oid_str, column_name) in columns {
        // Q-BRIDGE index = dot1qFdbId (1 sub-id) + MAC (6 octets).
        walk_column(
            session,
            ip,
            base_oid_str,
            &mut shortfall,
            |suffix, value| {
                let Some(mac) = qbridge_fdb_index_to_mac(suffix) else {
                    return;
                };
                if suffix.len() < 7 {
                    return;
                }
                // Key by MAC alone (drop fdb_id) so the same MAC learned across VLANs
                // collapses to one entry and merges with the legacy table's MAC key.
                let key = suffix[1..7]
                    .iter()
                    .map(|v| v.to_string())
                    .collect::<Vec<_>>()
                    .join(".");
                let entry = entries.entry(key).or_default();
                entry.mac_address = Some(mac);
                match column_name {
                    "port" => entry.port = value_to_i32(value),
                    "status" => entry.status = value_to_i32(value),
                    _ => {}
                }
            },
        )
        .await;
    }

    Ok(SnmpCollection {
        records: entries,
        complete: shortfall.complete,
        unsupported: false,
        reason: shortfall.reason,
        discarded: 0,
        discard_reason: None,
    })
}

/// Query local LLDP chassis ID (scalar GETs, not walks).
/// Returns the device's own LLDP identity.
pub async fn query_lldp_local(
    session: &mut Box<snmp2::AsyncSession>,
    ip: IpAddr,
) -> Result<Option<LldpLocalInfo>> {
    // GET lldpLocChassisIdSubtype
    let subtype_oid = parse_oid(oids::lldp::local::LLDP_LOC_CHASSIS_ID_SUBTYPE)?;
    let subtype = match timeout(SNMP_TIMEOUT, session.get(&subtype_oid)).await {
        Ok(Ok(mut response)) => response
            .varbinds
            .next()
            .and_then(|(_, value)| value_to_i32(&value))
            .map(|v| v as u8),
        Ok(Err(e)) => {
            debug!(
                "LLDP local chassis ID subtype GET failed from {}: {:?}",
                ip, e
            );
            None
        }
        Err(_) => {
            debug!("LLDP local chassis ID subtype GET timeout from {}", ip);
            None
        }
    };

    // GET lldpLocChassisId
    let chassis_oid = parse_oid(oids::lldp::local::LLDP_LOC_CHASSIS_ID)?;
    let chassis_bytes = match timeout(SNMP_TIMEOUT, session.get(&chassis_oid)).await {
        Ok(Ok(mut response)) => response.varbinds.next().and_then(|(_, value)| {
            if let Value::OctetString(bytes) = &value {
                Some(bytes.to_vec())
            } else {
                None
            }
        }),
        Ok(Err(e)) => {
            debug!("LLDP local chassis ID GET failed from {}: {:?}", ip, e);
            None
        }
        Err(_) => {
            debug!("LLDP local chassis ID GET timeout from {}", ip);
            None
        }
    };

    match (subtype, chassis_bytes) {
        (Some(subtype), Some(bytes)) => {
            debug!(
                "LLDP local info from {}: subtype={}, bytes_len={}",
                ip,
                subtype,
                bytes.len()
            );
            Ok(Some(LldpLocalInfo {
                chassis_id_subtype: subtype,
                chassis_id_bytes: bytes,
            }))
        }
        _ => {
            debug!("LLDP local info incomplete from {}", ip);
            Ok(None)
        }
    }
}

/// Query VLAN table for VLAN IDs and names.
/// Tries Q-BRIDGE dot1qVlanStaticName first, falls back to Cisco VTP vtpVlanName.
pub async fn query_vlan_table<T: SnmpWalkTransport>(
    session: &mut T,
    ip: IpAddr,
) -> Result<SnmpCollection<Vec<VlanInfo>>> {
    let mut vlans: Vec<VlanInfo> = Vec::new();
    let mut shortfall = Shortfall::default();

    // Try Q-BRIDGE dot1qVlanStaticName first. OID suffix is the VLAN ID.
    walk_column(
        session,
        ip,
        oids::vlan::q_bridge::DOT1Q_VLAN_STATIC_NAME,
        &mut shortfall,
        |suffix, value| {
            if let Some(&vlan_u64) = suffix.last()
                && let Some(name) = value_to_string(value)
            {
                vlans.push(VlanInfo {
                    vlan_id: vlan_u64 as u16,
                    name,
                });
            }
        },
    )
    .await;

    // Fall back to Cisco VTP if Q-BRIDGE returned nothing. VTP index is
    // mgmtDomainIndex.vlanId — use the last sub-id as the VLAN ID.
    if vlans.is_empty() {
        // A device with no Q-BRIDGE VLAN names has not fallen short if VTP answers instead, so
        // the fallback starts the reckoning again rather than inheriting the first walk's stop.
        shortfall = Shortfall::default();
        walk_column(
            session,
            ip,
            oids::vlan::cisco_vtp::VTP_VLAN_NAME,
            &mut shortfall,
            |suffix, value| {
                if let Some(&vlan_u64) = suffix.last()
                    && let Some(name) = value_to_string(value)
                {
                    vlans.push(VlanInfo {
                        vlan_id: vlan_u64 as u16,
                        name,
                    });
                }
            },
        )
        .await;
    }

    debug!(
        "VLAN table query from {} returned {} entries (Q-BRIDGE or VTP)",
        ip,
        vlans.len()
    );

    Ok(SnmpCollection::from_walk(vlans, shortfall))
}

/// Query per-port VLAN membership from Q-BRIDGE-MIB.
/// Uses dot1qPvid for native VLANs and dot1qVlanCurrentEgressPorts/UntaggedPorts
/// for tagged VLAN membership. Resolves bridge ports to ifIndex.
pub async fn query_port_vlan_membership<T: SnmpWalkTransport>(
    session: &mut T,
    ip: IpAddr,
    // Step 1 (`query_bridge_port_mapping`) is done by the caller and shared with
    // `query_bridge_fdb`; every result below is keyed by bridge port.
    bridge_ports: &SnmpCollection<HashMap<i32, i32>>,
) -> Result<SnmpCollection<Vec<PortVlanMembership>>> {
    // Seeded from the shared bridge-port walk: when *that* failed, everything keyed by it
    // inherits the reason rather than inventing one of its own.
    let mut shortfall = Shortfall {
        complete: bridge_ports.complete,
        reason: bridge_ports.reason,
    };
    let port_to_if_index = &bridge_ports.records;

    if port_to_if_index.is_empty() {
        debug!(
            "No bridge port mappings from {} — skipping VLAN membership",
            ip
        );
        return Ok(SnmpCollection {
            records: Vec::new(),
            complete: shortfall.complete,
            unsupported: false,
            reason: shortfall.reason,
            discarded: 0,
            discard_reason: None,
        });
    }

    // Step 2: Walk dot1qPvid for native VLAN per bridge port. OID suffix is the
    // bridge port number; value is the native VLAN ID.
    let mut native_vlans: HashMap<i32, u16> = HashMap::new();
    walk_column(
        session,
        ip,
        oids::vlan::q_bridge::DOT1Q_PVID,
        &mut shortfall,
        |suffix, value| {
            if let Some(&port_u64) = suffix.last()
                && let Some(vlan_id) = value_to_u16(value)
            {
                native_vlans.insert(port_u64 as i32, vlan_id);
            }
        },
    )
    .await;

    // Step 3: Walk dot1qVlanCurrentEgressPorts — PortList bitmap per VLAN, indexed
    // by timeFilter.vlanId (last sub-id is the VLAN ID).
    let mut egress_by_port: HashMap<i32, Vec<u16>> = HashMap::new();
    walk_column(
        session,
        ip,
        oids::vlan::q_bridge::DOT1Q_VLAN_CURRENT_EGRESS_PORTS,
        &mut shortfall,
        |suffix, value| {
            if let Some(&vlan_u64) = suffix.last()
                && let Value::OctetString(bytes) = value
            {
                let vlan_id = vlan_u64 as u16;
                for bp in parse_portlist_bitmap(bytes) {
                    egress_by_port.entry(bp).or_default().push(vlan_id);
                }
            }
        },
    )
    .await;

    // Step 4: Walk dot1qVlanCurrentUntaggedPorts — same bitmap format.
    let mut untagged_by_port: HashMap<i32, Vec<u16>> = HashMap::new();
    walk_column(
        session,
        ip,
        oids::vlan::q_bridge::DOT1Q_VLAN_CURRENT_UNTAGGED_PORTS,
        &mut shortfall,
        |suffix, value| {
            if let Some(&vlan_u64) = suffix.last()
                && let Value::OctetString(bytes) = value
            {
                let vlan_id = vlan_u64 as u16;
                for bp in parse_portlist_bitmap(bytes) {
                    untagged_by_port.entry(bp).or_default().push(vlan_id);
                }
            }
        },
    )
    .await;

    // Step 5: Assemble per-port membership, resolving bridge port → ifIndex
    let mut result: Vec<PortVlanMembership> = Vec::new();

    for (&bridge_port, &if_index) in port_to_if_index {
        let native_vlan = native_vlans.get(&bridge_port).copied();
        let egress_vlans = egress_by_port.get(&bridge_port);
        let untagged_vlans = untagged_by_port.get(&bridge_port);

        // Tagged VLANs = egress VLANs minus untagged VLANs for this port
        let tagged_vlans: Vec<u16> = match egress_vlans {
            Some(egress) => {
                let untagged_set: std::collections::HashSet<u16> = untagged_vlans
                    .map(|v| v.iter().copied().collect())
                    .unwrap_or_default();
                egress
                    .iter()
                    .copied()
                    .filter(|v| !untagged_set.contains(v))
                    .collect()
            }
            None => Vec::new(),
        };

        // Only include ports that have some VLAN data
        if native_vlan.is_some() || !tagged_vlans.is_empty() {
            result.push(PortVlanMembership {
                if_index,
                native_vlan,
                tagged_vlans,
            });
        }
    }

    debug!(
        "VLAN membership query from {} returned {} port memberships ({} bridge port mappings)",
        ip,
        result.len(),
        port_to_if_index.len()
    );

    Ok(SnmpCollection {
        records: result,
        complete: shortfall.complete,
        unsupported: false,
        reason: shortfall.reason,
        discarded: 0,
        discard_reason: None,
    })
}

#[cfg(test)]
mod walk_tests {
    use super::*;
    use std::collections::VecDeque;

    const BASE: &str = "1.3.6.1.2.1.2.2.1.1";

    fn ip() -> IpAddr {
        "192.0.2.1".parse().unwrap()
    }

    fn page(oids: &[&str]) -> Vec<Vec<u64>> {
        oids.iter()
            .map(|s| s.split('.').map(|p| p.parse().unwrap()).collect())
            .collect()
    }

    /// Serves canned pages of OIDs to `walk_subtree`. Once `pages` is drained it repeats
    /// `repeat` forever, which is how a device that never advances its OID is modelled.
    /// Only OIDs are stored — `Value` isn't `Clone`, and the walk's termination logic
    /// only cares about OID progression — so each page mints fresh integer values.
    struct MockTransport {
        pages: VecDeque<Vec<Vec<u64>>>,
        repeat: Option<Vec<Vec<u64>>>,
    }

    impl MockTransport {
        fn scripted(pages: &[Vec<Vec<u64>>]) -> Self {
            Self {
                pages: pages.iter().cloned().collect(),
                repeat: None,
            }
        }

        fn stalling(p: Vec<Vec<u64>>) -> Self {
            Self {
                pages: VecDeque::new(),
                repeat: Some(p),
            }
        }

        fn next_page(&mut self) -> Varbinds<'static> {
            self.pages
                .pop_front()
                .or_else(|| self.repeat.clone())
                .unwrap_or_default()
                .into_iter()
                .map(|o| (o, Value::Integer(1)))
                .collect()
        }
    }

    #[async_trait::async_trait]
    impl SnmpWalkTransport for MockTransport {
        async fn walk_getbulk<'a>(&'a mut self, _from: &[u64], _max: u32) -> Result<WalkPage<'a>> {
            Ok(WalkPage::Varbinds(self.next_page()))
        }

        async fn walk_getnext<'a>(&'a mut self, _from: &[u64]) -> Result<Varbinds<'a>> {
            Ok(self.next_page())
        }
    }

    /// A device that keeps answering with the same in-subtree OID must not walk to the
    /// entry cap (which on a live host burns the whole integration budget) — the
    /// strict-advance guard has to cut it short and report a partial walk.
    #[tokio::test]
    async fn walk_terminates_when_oid_does_not_advance() {
        let mut session = MockTransport::stalling(page(&["1.3.6.1.2.1.2.2.1.1.5"]));

        let mut seen = 0usize;
        let complete = walk_subtree(&mut session, ip(), BASE, |_suffix, _v| seen += 1)
            .await
            .unwrap()
            .is_complete();

        assert!(!complete, "a non-advancing walk must report as partial");
        assert!(
            seen < MAX_WALK_ENTRIES,
            "guard must stop the walk, not run to the cap (saw {seen} entries)"
        );
    }

    /// The guard must not fire on a normal multi-page walk: each page's tail OID
    /// strictly exceeds the OID it was requested from.
    #[tokio::test]
    async fn walk_completes_across_advancing_pages() {
        let mut session = MockTransport::scripted(&[
            page(&["1.3.6.1.2.1.2.2.1.1.1", "1.3.6.1.2.1.2.2.1.1.2"]),
            page(&["1.3.6.1.2.1.2.2.1.1.3", "1.3.6.1.2.1.2.2.1.1.4"]),
            // Next column — outside the base subtree, so the walk ends naturally.
            page(&["1.3.6.1.2.1.2.2.1.2.1"]),
        ]);

        let mut suffixes = Vec::new();
        let complete = walk_subtree(&mut session, ip(), BASE, |suffix, _v| {
            suffixes.push(suffix.to_vec())
        })
        .await
        .unwrap()
        .is_complete();

        assert!(
            complete,
            "a walk that reaches the end of the subtree is complete"
        );
        assert_eq!(suffixes, vec![vec![1], vec![2], vec![3], vec![4]]);
    }
}

/// `walk_if_table` assembles one interface per ifIndex across eleven separate column walks, and
/// until now had no test at all — the multi-column assembly, the row-minting and the `complete`
/// aggregation were all uncovered, which is how a foreign interface ended up on a switch and was
/// still reported as an authoritative full ifTable.
#[cfg(test)]
mod if_table_tests {
    use super::*;
    use crate::server::snmp::resolution::lldp::LldpChassisId;

    const IF_INDEX: &str = "1.3.6.1.2.1.2.2.1.1";
    const IF_DESCR: &str = "1.3.6.1.2.1.2.2.1.2";

    /// A value an agent can return. `Value` borrows, so the test data is `'static`.
    #[derive(Clone)]
    enum Canned {
        Int(i64),
        Str(&'static str),
        /// Raw octets, for columns whose value is not text — an `lldpLocPortId` carrying a MAC.
        Bytes(&'static [u8]),
    }

    /// An agent backed by a sorted OID table, answering GETNEXT/GETBULK the way a real one does:
    /// every row strictly greater than the requested OID, in order. That is what makes the
    /// multi-column walk behave as it does in production — each column walk asks from its own
    /// base and stops when the responses leave that subtree.
    struct FakeAgent {
        rows: Vec<(Vec<u64>, Canned)>,
    }

    impl FakeAgent {
        fn new(rows: &[(&str, Canned)]) -> Self {
            let mut rows: Vec<(Vec<u64>, Canned)> = rows
                .iter()
                .map(|(oid, v)| {
                    (
                        oid.split('.').map(|p| p.parse().unwrap()).collect(),
                        v.clone(),
                    )
                })
                .collect();
            rows.sort_by(|a, b| a.0.cmp(&b.0));
            Self { rows }
        }

        /// The ifTable of a switch whose 16 ports live at high ifIndexes, like the Omada
        /// TL-SG3216 in the SNMP sim.
        fn omada() -> Vec<(&'static str, Canned)> {
            let mut rows = vec![
                ("1.3.6.1.2.1.2.2.1.1.1", Canned::Int(1)),
                ("1.3.6.1.2.1.2.2.1.2.1", Canned::Str("Vlan-interface1")),
            ];
            // A handful of ports is enough to prove the assembly; the real device has 16.
            for (idx, oid, descr) in [
                (
                    49153u64,
                    "1.3.6.1.2.1.2.2.1.1.49153",
                    "gigabitEthernet 1/0/1",
                ),
                (49154, "1.3.6.1.2.1.2.2.1.1.49154", "gigabitEthernet 1/0/2"),
                (49155, "1.3.6.1.2.1.2.2.1.1.49155", "gigabitEthernet 1/0/3"),
            ] {
                rows.push((oid, Canned::Int(idx as i64)));
                rows.push((
                    match idx {
                        49153 => "1.3.6.1.2.1.2.2.1.2.49153",
                        49154 => "1.3.6.1.2.1.2.2.1.2.49154",
                        _ => "1.3.6.1.2.1.2.2.1.2.49155",
                    },
                    Canned::Str(descr),
                ));
            }
            rows
        }

        fn page(&self, from: &[u64]) -> Varbinds<'_> {
            let page: Varbinds<'_> = self
                .rows
                .iter()
                .filter(|(oid, _)| oid.as_slice() > from)
                .take(BULK_MAX_REPETITIONS as usize)
                .map(|(oid, v)| {
                    let value = match v {
                        Canned::Int(i) => Value::Integer(*i),
                        Canned::Str(s) => Value::OctetString(s.as_bytes()),
                        Canned::Bytes(b) => Value::OctetString(b),
                    };
                    (oid.clone(), value)
                })
                .collect();

            // Past the last row a real agent says so rather than answering with nothing — an
            // empty response is abnormal and the walk rightly treats it as truncation. Columns
            // this device doesn't implement have to end this way or every walk reads as partial.
            if page.is_empty() {
                return vec![(from.to_vec(), Value::EndOfMibView)];
            }
            page
        }
    }

    #[async_trait::async_trait]
    impl SnmpWalkTransport for FakeAgent {
        async fn walk_getbulk<'a>(&'a mut self, from: &[u64], _max: u32) -> Result<WalkPage<'a>> {
            Ok(WalkPage::Varbinds(self.page(from)))
        }

        async fn walk_getnext<'a>(&'a mut self, from: &[u64]) -> Result<Varbinds<'a>> {
            Ok(self.page(from))
        }
    }

    fn ip() -> IpAddr {
        "192.0.2.1".parse().unwrap()
    }

    #[tokio::test]
    async fn assembles_one_entry_per_if_index_across_columns() {
        let mut agent = FakeAgent::new(&FakeAgent::omada());

        let walk = walk_if_table(&mut agent, ip()).await.unwrap();
        let entries = walk.entries;

        assert!(walk.set_complete && walk.attributes_complete);
        assert_eq!(
            entries.iter().map(|e| e.if_index).collect::<Vec<_>>(),
            vec![1, 49153, 49154, 49155],
            "every ifIndex appears exactly once, in order"
        );
        assert_eq!(entries[0].if_descr.as_deref(), Some("Vlan-interface1"));
        assert_eq!(
            entries[1].if_descr.as_deref(),
            Some("gigabitEthernet 1/0/1"),
            "a high ifIndex must keep the description from its own column"
        );
    }

    /// The reported defect: a switch came back with an interface belonging to a different device.
    ///
    /// Every column mints a row on sight, so a single varbind under `ifDescr` for an ifIndex the
    /// device never listed in `ifIndex` was enough to invent an interface — and the walk still
    /// reported itself complete, which lets the server prune real interfaces against a table it
    /// should not trust (#649). The row must be discarded and the walk must admit it is partial.
    #[tokio::test]
    async fn a_row_for_an_unlisted_if_index_is_discarded_and_makes_the_walk_partial() {
        let mut rows = FakeAgent::omada();
        // ifIndex 2 exists only in the ifDescr column — the shape of the foreign row.
        rows.push(("1.3.6.1.2.1.2.2.1.2.2", Canned::Str("ge-0/0/1")));
        let mut agent = FakeAgent::new(&rows);

        let walk = walk_if_table(&mut agent, ip()).await.unwrap();
        let entries = walk.entries;

        assert!(
            !entries.iter().any(|e| e.if_index == 2),
            "an ifIndex the device never listed must not become an interface"
        );
        assert_eq!(
            entries.iter().map(|e| e.if_index).collect::<Vec<_>>(),
            vec![1, 49153, 49154, 49155]
        );
        assert!(
            !walk.set_complete,
            "a table carrying rows the device never listed is not authoritative, so the server \
             must not prune against it"
        );
    }

    /// The gap that let a foreign interface onto switch-exos-01: the guard used to engage only
    /// when the index column *finished*, so on the one scan where that column was cut short — the
    /// scan most likely to be carrying stray responses — it switched itself off and a row for an
    /// ifIndex the device never listed became an interface.
    ///
    /// A truncated column still names the indexes it did return, and those are still the only
    /// interfaces the device claimed.
    #[tokio::test]
    async fn a_truncated_index_column_still_rejects_indexes_it_never_reported() {
        struct TruncatedIndexWithGhost {
            agent: FakeAgent,
        }

        #[async_trait::async_trait]
        impl SnmpWalkTransport for TruncatedIndexWithGhost {
            async fn walk_getbulk<'a>(
                &'a mut self,
                from: &[u64],
                max: u32,
            ) -> Result<WalkPage<'a>> {
                // The index column answers once, then dies — so it reports 1 and 49153 only.
                if from == [1, 3, 6, 1, 2, 1, 2, 2, 1, 1] {
                    return Ok(WalkPage::Varbinds(vec![
                        (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 1], Value::Integer(1)),
                        (
                            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 49153],
                            Value::Integer(49153),
                        ),
                    ]));
                }
                if from.starts_with(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 1]) {
                    return Err(anyhow::anyhow!("getbulk timed out"));
                }
                self.agent.walk_getbulk(from, max).await
            }

            async fn walk_getnext<'a>(&'a mut self, from: &[u64]) -> Result<Varbinds<'a>> {
                if from.starts_with(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 1]) {
                    return Err(anyhow::anyhow!("getnext timed out"));
                }
                self.agent.walk_getnext(from).await
            }
        }

        // The ifDescr column carries a row for ifIndex 2, which the index column never named.
        let mut rows = FakeAgent::omada();
        rows.push(("1.3.6.1.2.1.2.2.1.2.2", Canned::Str("ge-0/0/1")));
        let mut session = TruncatedIndexWithGhost {
            agent: FakeAgent::new(&rows),
        };

        let walk = walk_if_table(&mut session, ip()).await.unwrap();

        assert!(
            !walk.entries.iter().any(|e| e.if_index == 2),
            "a row the index column never named must be rejected even when that column was cut \
             short — that is precisely when stray responses are in play"
        );
        assert_eq!(
            walk.entries.iter().map(|e| e.if_index).collect::<Vec<_>>(),
            vec![1, 49153],
            "only the indexes the device actually reported survive"
        );
        assert!(
            !walk.set_complete,
            "a cut-short index column is never an authoritative set"
        );
    }

    /// The guard only applies once the device has actually told us its ifIndex set. An agent that
    /// serves no ifIndex column at all still gets its other columns, as before.
    #[tokio::test]
    async fn a_device_serving_no_if_index_column_still_yields_interfaces() {
        let mut agent = FakeAgent::new(&[
            ("1.3.6.1.2.1.2.2.1.2.7", Canned::Str("eth7")),
            ("1.3.6.1.2.1.2.2.1.3.7", Canned::Int(6)),
        ]);

        let walk = walk_if_table(&mut agent, ip()).await.unwrap();

        assert_eq!(walk.entries.len(), 1);
        assert_eq!(walk.entries[0].if_index, 7);
        assert_eq!(walk.entries[0].if_descr.as_deref(), Some("eth7"));
    }

    /// A flaky attribute column costs descriptions, not interfaces.
    ///
    /// The two used to be one flag, so a timed-out `ifDescr` read both blocked the server-side
    /// prune — leaving stale interfaces on the host forever — and told the operator interfaces
    /// might be missing when every one had been found.
    #[tokio::test]
    async fn a_truncated_attribute_column_keeps_the_interface_set_authoritative() {
        struct FlakyDescr {
            agent: FakeAgent,
        }

        #[async_trait::async_trait]
        impl SnmpWalkTransport for FlakyDescr {
            async fn walk_getbulk<'a>(
                &'a mut self,
                from: &[u64],
                max: u32,
            ) -> Result<WalkPage<'a>> {
                // ifDescr is column 2; cut it short the way a timeout does.
                if from.starts_with(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 2]) {
                    return Err(anyhow::anyhow!("getbulk timed out"));
                }
                self.agent.walk_getbulk(from, max).await
            }

            async fn walk_getnext<'a>(&'a mut self, from: &[u64]) -> Result<Varbinds<'a>> {
                if from.starts_with(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 2]) {
                    return Err(anyhow::anyhow!("getnext timed out"));
                }
                self.agent.walk_getnext(from).await
            }
        }

        let mut session = FlakyDescr {
            agent: FakeAgent::new(&FakeAgent::omada()),
        };

        let walk = walk_if_table(&mut session, ip()).await.unwrap();

        assert_eq!(
            walk.entries.iter().map(|e| e.if_index).collect::<Vec<_>>(),
            vec![1, 49153, 49154, 49155],
            "the interface set comes from the ifIndex column, which was unaffected"
        );
        assert!(
            walk.set_complete,
            "every interface the device listed is present, so the set is prunable"
        );
        assert!(
            !walk.attributes_complete,
            "descriptions are missing and the operator should be told so"
        );
        assert!(walk.entries.iter().all(|e| e.if_descr.is_none()));
    }

    /// The converse: losing the index column loses the set, whatever else succeeded.
    #[tokio::test]
    async fn a_truncated_index_column_makes_the_set_unauthoritative() {
        struct FlakyIndex {
            agent: FakeAgent,
        }

        #[async_trait::async_trait]
        impl SnmpWalkTransport for FlakyIndex {
            async fn walk_getbulk<'a>(
                &'a mut self,
                from: &[u64],
                max: u32,
            ) -> Result<WalkPage<'a>> {
                if from.starts_with(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 1]) {
                    return Err(anyhow::anyhow!("getbulk timed out"));
                }
                self.agent.walk_getbulk(from, max).await
            }

            async fn walk_getnext<'a>(&'a mut self, from: &[u64]) -> Result<Varbinds<'a>> {
                if from.starts_with(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 1]) {
                    return Err(anyhow::anyhow!("getnext timed out"));
                }
                self.agent.walk_getnext(from).await
            }
        }

        let mut session = FlakyIndex {
            agent: FakeAgent::new(&FakeAgent::omada()),
        };

        let walk = walk_if_table(&mut session, ip()).await.unwrap();

        assert!(
            !walk.set_complete,
            "without the index column we cannot know which interfaces exist, so pruning must \
             stay blocked"
        );
    }

    /// A neighbour record with no chassis ID is malformed — IEEE 802.1AB makes the chassis ID a
    /// mandatory TLV — and in practice means the chassis column was cut short while the port-id
    /// and sys-name columns completed. Emitting it overwrote a good chassis ID with NULL, and a
    /// row without one is excluded from L2 resolution entirely, so the link could never recover.
    #[tokio::test]
    async fn a_neighbour_without_a_chassis_id_is_dropped_and_reported_partial() {
        // lldpRemTable index is timeMark.localPortNum.remIndex; port id and sys name are present
        // for remIndex 1, chassis id is not.
        let mut agent = FakeAgent::new(&[
            ("1.0.8802.1.1.2.1.4.1.1.7.0.1.1", Canned::Str("41")),
            (
                "1.0.8802.1.1.2.1.4.1.1.9.0.1.1",
                Canned::Str("switch-core-01"),
            ),
        ]);

        let walk = query_lldp_neighbors(&mut agent, ip()).await.unwrap();

        assert!(
            walk.records.is_empty(),
            "a chassis-less neighbour must not reach the server"
        );
        assert!(
            !walk.complete,
            "dropping a malformed record means this walk is not authoritative, so the server \
             must keep what it already has"
        );
        assert_eq!(
            walk.discarded, 1,
            "the count has to survive to the caller — it is what tells an operator the device \
             answered and the record itself was unusable"
        );
    }

    /// A record whose chassis *value* arrived but whose subtype column answered with a
    /// non-integer. Indistinguishable from a truncated walk in the old logging, and the two call
    /// for opposite responses: one is worth a rescan, the other never will be. GH #668.
    #[tokio::test]
    async fn a_chassis_id_subtype_of_the_wrong_type_is_reported_as_a_discard() {
        let mut agent = FakeAgent::new(&[
            // .4 is lldpRemChassisIdSubtype and must be an integer; this agent sends a string.
            ("1.0.8802.1.1.2.1.4.1.1.4.0.1.1", Canned::Str("macAddress")),
            (
                "1.0.8802.1.1.2.1.4.1.1.5.0.1.1",
                Canned::Str("00:1a:2b:00:10:00"),
            ),
            ("1.0.8802.1.1.2.1.4.1.1.7.0.1.1", Canned::Str("41")),
        ]);

        let walk = query_lldp_neighbors(&mut agent, ip()).await.unwrap();

        assert!(walk.records.is_empty());
        assert_eq!(walk.discarded, 1);
    }

    /// The mirror: the subtype is fine and the chassis id itself is not an OCTET STRING.
    #[tokio::test]
    async fn a_chassis_id_value_of_the_wrong_type_is_reported_as_a_discard() {
        let mut agent = FakeAgent::new(&[
            ("1.0.8802.1.1.2.1.4.1.1.4.0.1.1", Canned::Int(4)),
            // .5 must be an OCTET STRING.
            ("1.0.8802.1.1.2.1.4.1.1.5.0.1.1", Canned::Int(0)),
            ("1.0.8802.1.1.2.1.4.1.1.7.0.1.1", Canned::Str("41")),
        ]);

        let walk = query_lldp_neighbors(&mut agent, ip()).await.unwrap();

        assert!(walk.records.is_empty());
        assert_eq!(walk.discarded, 1);
    }

    /// The rows a truncated chassis column never reached are indistinguishable from rows it never
    /// had — both are absent from it — so they land in the ghost-row bucket. Reporting them as
    /// ghosts tells the operator their firmware is at fault and a rescan is pointless, when a
    /// rescan is in fact the entire remedy. Truncation has to outrank the count.
    #[tokio::test]
    async fn a_cut_short_chassis_column_is_not_reported_as_a_firmware_defect() {
        struct TruncatedChassis {
            agent: FakeAgent,
        }

        // .1.0.8802.1.1.2.1.4.1.1.5 — lldpRemChassisId, the column that stops answering.
        const CHASSIS_ID: [u64; 11] = [1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 5];

        #[async_trait::async_trait]
        impl SnmpWalkTransport for TruncatedChassis {
            async fn walk_getbulk<'a>(
                &'a mut self,
                from: &[u64],
                max: u32,
            ) -> Result<WalkPage<'a>> {
                if from.starts_with(&CHASSIS_ID) {
                    return Err(anyhow::anyhow!("getbulk timed out"));
                }
                self.agent.walk_getbulk(from, max).await
            }

            async fn walk_getnext<'a>(&'a mut self, from: &[u64]) -> Result<Varbinds<'a>> {
                if from.starts_with(&CHASSIS_ID) {
                    return Err(anyhow::anyhow!("getnext timed out"));
                }
                self.agent.walk_getnext(from).await
            }
        }

        let mut session = TruncatedChassis {
            agent: FakeAgent::new(&[
                ("1.0.8802.1.1.2.1.4.1.1.4.0.1.1", Canned::Int(4)),
                (
                    "1.0.8802.1.1.2.1.4.1.1.5.0.1.1",
                    Canned::Str("00:1a:2b:00:10:00"),
                ),
                ("1.0.8802.1.1.2.1.4.1.1.7.0.1.1", Canned::Str("41")),
            ]),
        };

        let walk = query_lldp_neighbors(&mut session, ip()).await.unwrap();

        assert!(walk.discarded > 0);
        assert_eq!(
            walk.discard_reason,
            Some(MalformedNeighbourReason::WalkCutShort),
            "a read that fell short is the one cause a rescan can recover from, and it must not \
             be outvoted by rows it is itself responsible for"
        );
    }

    /// A ghost row: a `(localPortNum, remIndex)` that only the later columns ever mention. There
    /// was never a chassis ID to lose, so this is not evidence of a cut-short chassis column —
    /// the distinction the walk previously could not draw at all.
    #[tokio::test]
    async fn a_row_only_the_later_columns_mention_is_still_discarded() {
        let mut agent = FakeAgent::new(&[
            // A well-formed neighbour at remIndex 1...
            ("1.0.8802.1.1.2.1.4.1.1.4.0.1.1", Canned::Int(4)),
            (
                "1.0.8802.1.1.2.1.4.1.1.5.0.1.1",
                Canned::Str("00:1a:2b:00:10:00"),
            ),
            ("1.0.8802.1.1.2.1.4.1.1.7.0.1.1", Canned::Str("41")),
            // ...and a sys-name row at remIndex 2 that the chassis columns never listed.
            ("1.0.8802.1.1.2.1.4.1.1.9.0.1.2", Canned::Str("ghost")),
        ]);

        let walk = query_lldp_neighbors(&mut agent, ip()).await.unwrap();

        assert_eq!(
            walk.records.len(),
            1,
            "the well-formed neighbour must still come through"
        );
        assert_eq!(walk.discarded, 1);
    }

    /// Nothing discarded means nothing to report — the count must not fire on a healthy walk.
    #[tokio::test]
    async fn a_clean_walk_discards_nothing() {
        let mut agent = FakeAgent::new(&[
            ("1.0.8802.1.1.2.1.4.1.1.4.0.1.1", Canned::Int(4)),
            (
                "1.0.8802.1.1.2.1.4.1.1.5.0.1.1",
                Canned::Str("00:1a:2b:00:10:00"),
            ),
            ("1.0.8802.1.1.2.1.4.1.1.7.0.1.1", Canned::Str("41")),
        ]);

        let walk = query_lldp_neighbors(&mut agent, ip()).await.unwrap();

        assert_eq!(walk.records.len(), 1);
        assert_eq!(walk.discarded, 0);
        assert!(walk.complete);
    }

    /// A complete neighbour record still comes through intact.
    #[tokio::test]
    async fn a_complete_neighbour_record_is_collected() {
        let mut agent = FakeAgent::new(&[
            ("1.0.8802.1.1.2.1.4.1.1.4.0.1.1", Canned::Int(4)),
            (
                "1.0.8802.1.1.2.1.4.1.1.5.0.1.1",
                Canned::Str("00:1a:2b:00:10:00"),
            ),
            ("1.0.8802.1.1.2.1.4.1.1.6.0.1.1", Canned::Int(7)),
            ("1.0.8802.1.1.2.1.4.1.1.7.0.1.1", Canned::Str("41")),
            (
                "1.0.8802.1.1.2.1.4.1.1.9.0.1.1",
                Canned::Str("switch-core-01"),
            ),
        ]);

        let walk = query_lldp_neighbors(&mut agent, ip()).await.unwrap();

        assert_eq!(walk.records.len(), 1);
        assert!(walk.complete);
        let n = &walk.records[0];
        assert_eq!(n.local_port_index, 1);
        assert_eq!(n.remote_sys_name.as_deref(), Some("switch-core-01"));
        assert!(n.remote_chassis_id_bytes.is_some());
    }

    /// GH #668, the reporter's TP-Link TL-SX3016F. The OIDs below are their `snmpwalk -Ox` output
    /// verbatim: this firmware omits `lldpRemTimeMark` and indexes on `localPortNum.remIndex`
    /// alone, so every row arrives one sub-id shorter than the MIB describes.
    ///
    /// Requiring three sub-ids did not merely mis-parse them, it erased the switch without a
    /// trace: no record was built, so nothing reached the discard counters, the walk still
    /// reported itself complete, and an empty result from a sixteen-port switch was then treated
    /// as authoritative and cleared the LLDP data the server held. It was the only failure in this
    /// query that produced no warning at all, which is why the device appeared in none of the
    /// reporter's scan warnings while every other problem device did.
    #[tokio::test]
    async fn a_neighbour_table_indexed_without_a_time_mark_is_read() {
        let mut agent = FakeAgent::new(&[
            // lldpRemChassisIdSubtype — macAddress(4) on local ports 1, 3 and 5.
            ("1.0.8802.1.1.2.1.4.1.1.4.1.1", Canned::Int(4)),
            ("1.0.8802.1.1.2.1.4.1.1.4.3.1", Canned::Int(4)),
            ("1.0.8802.1.1.2.1.4.1.1.4.5.1", Canned::Int(4)),
            // lldpRemChassisId — MACs as ASCII text rather than six raw octets.
            (
                "1.0.8802.1.1.2.1.4.1.1.5.1.1",
                Canned::Str("00:AD:24:89:CC:F0"),
            ),
            (
                "1.0.8802.1.1.2.1.4.1.1.5.3.1",
                Canned::Str("40:A6:B7:B9:D8:85"),
            ),
            (
                "1.0.8802.1.1.2.1.4.1.1.5.5.1",
                Canned::Str("18:66:DA:5D:AA:8E"),
            ),
            ("1.0.8802.1.1.2.1.4.1.1.6.1.1", Canned::Int(5)),
            ("1.0.8802.1.1.2.1.4.1.1.7.1.1", Canned::Str("1/0/1")),
            (
                "1.0.8802.1.1.2.1.4.1.1.9.1.1",
                Canned::Str("switch-core-01"),
            ),
        ]);

        let walk = query_lldp_neighbors(&mut agent, ip()).await.unwrap();

        let mut ports: Vec<i32> = walk.records.iter().map(|n| n.local_port_index).collect();
        ports.sort_unstable();
        assert_eq!(
            ports,
            vec![1, 3, 5],
            "the last two sub-ids are the local port and remote index under either index layout"
        );
        assert_eq!(walk.discarded, 0);
        assert!(
            walk.complete,
            "nothing was lost, so this walk may overwrite what the server holds"
        );

        // The far end has to survive as far as a chassis ID, or the rows resolve to nothing.
        let port_one = walk
            .records
            .iter()
            .find(|n| n.local_port_index == 1)
            .expect("local port 1");
        let chassis = LldpChassisId::from_snmp(
            port_one.remote_chassis_id_subtype.unwrap(),
            port_one.remote_chassis_id_bytes.as_ref().unwrap(),
        );
        assert_eq!(
            chassis,
            Some(LldpChassisId::MacAddress("00:ad:24:89:cc:f0".to_string()))
        );
    }

    /// The floor under the fix above. An index we still cannot key has to be counted and reported,
    /// not skipped — silently dropping a row is precisely what hid the TL-SX3016F, and a firmware
    /// serving some other shape must not be able to hide the same way.
    #[tokio::test]
    async fn an_index_too_short_to_key_is_reported_rather_than_skipped() {
        let mut agent = FakeAgent::new(&[
            ("1.0.8802.1.1.2.1.4.1.1.4.1", Canned::Int(4)),
            (
                "1.0.8802.1.1.2.1.4.1.1.5.1",
                Canned::Str("00:1a:2b:00:10:00"),
            ),
        ]);

        let walk = query_lldp_neighbors(&mut agent, ip()).await.unwrap();

        assert!(walk.records.is_empty());
        assert!(walk.discarded > 0, "the rows must be accounted for");
        assert!(
            !walk.complete,
            "an unreadable row means the result is not the whole truth, so it must not overwrite"
        );
        assert_eq!(
            walk.discard_reason,
            Some(MalformedNeighbourReason::UnreadableIndex),
            "the operator needs the cause, not just the count — this one no rescan will fix"
        );
    }

    /// The management-address table repeats the neighbour key before its own sub-ids, so the same
    /// firmware shortens it the same way. The address is enrichment, but attaching it to a
    /// neighbour that does not exist loses it silently.
    #[tokio::test]
    async fn a_management_address_survives_a_neighbour_index_without_a_time_mark() {
        let mut agent = FakeAgent::new(&[
            ("1.0.8802.1.1.2.1.4.1.1.4.3.1", Canned::Int(4)),
            (
                "1.0.8802.1.1.2.1.4.1.1.5.3.1",
                Canned::Str("40:A6:B7:B9:D8:85"),
            ),
            // lldpRemManAddrIfSubtype, indexed localPortNum.remIndex.addrSubtype.addrLen.addr —
            // ipV4(1), four octets, 192.168.7.245.
            (
                "1.0.8802.1.1.2.1.4.2.1.3.3.1.1.4.192.168.7.245",
                Canned::Int(2),
            ),
        ]);

        let walk = query_lldp_neighbors(&mut agent, ip()).await.unwrap();

        assert_eq!(walk.records.len(), 1);
        assert_eq!(
            walk.records[0].remote_mgmt_addr,
            Some("192.168.7.245".parse::<IpAddr>().unwrap())
        );
    }

    /// A whole-query timeout yields the `Default`, and that must not read as a device
    /// authoritatively reporting no neighbours — otherwise one slow switch wipes every link on it.
    #[test]
    fn a_defaulted_collection_is_never_authoritative() {
        let timed_out: SnmpCollection<Vec<LldpNeighbor>> = Default::default();
        assert!(timed_out.records.is_empty());
        assert!(!timed_out.complete);
    }

    /// A response that leaves the subtree *without advancing* is not this walk's natural end — it
    /// is an answer to some other question. Reporting it as a finished column is what let a
    /// silently short ifTable claim to be complete.
    #[tokio::test]
    async fn a_non_advancing_out_of_subtree_response_reports_partial() {
        struct StaleAgent;

        #[async_trait::async_trait]
        impl SnmpWalkTransport for StaleAgent {
            async fn walk_getbulk<'a>(
                &'a mut self,
                _from: &[u64],
                _max: u32,
            ) -> Result<WalkPage<'a>> {
                // Below the requested base, so it neither belongs to the subtree nor advances.
                Ok(WalkPage::Varbinds(vec![(
                    vec![1, 3, 6, 1, 2, 1, 1, 1, 0],
                    Value::Integer(1),
                )]))
            }

            async fn walk_getnext<'a>(&'a mut self, _from: &[u64]) -> Result<Varbinds<'a>> {
                unreachable!("getbulk answers first")
            }
        }

        let complete = walk_subtree(&mut StaleAgent, ip(), IF_DESCR, |_, _| {})
            .await
            .unwrap()
            .is_complete();
        assert!(!complete);
    }

    /// The other side of that rule: a genuine end-of-column response *does* advance past the
    /// subtree, and must still count as a complete walk.
    #[tokio::test]
    async fn a_natural_end_of_column_still_reports_complete() {
        let mut agent = FakeAgent::new(&[
            ("1.3.6.1.2.1.2.2.1.1.1", Canned::Int(1)),
            ("1.3.6.1.2.1.2.2.1.2.1", Canned::Str("eth0")),
        ]);

        let mut seen = 0usize;
        let complete = walk_subtree(&mut agent, ip(), IF_INDEX, |_, _| seen += 1)
            .await
            .unwrap()
            .is_complete();

        assert!(complete, "walking off the end of a column is a natural end");
        assert_eq!(seen, 1);
    }

    /// An agent with no LLDP-MIB at all: every request under it comes back `noSuchObject`,
    /// which is what `snmpwalk 1.0.8802.1.1.2.1.4.1` reports on a Ubiquiti USW-Pro-Max
    /// ("No Such Object available on this agent at this OID").
    struct NoLldpMib;

    #[async_trait::async_trait]
    impl SnmpWalkTransport for NoLldpMib {
        async fn walk_getbulk<'a>(&'a mut self, from: &[u64], _max: u32) -> Result<WalkPage<'a>> {
            Ok(WalkPage::Varbinds(vec![(
                from.to_vec(),
                Value::NoSuchObject,
            )]))
        }

        async fn walk_getnext<'a>(&'a mut self, from: &[u64]) -> Result<Varbinds<'a>> {
            Ok(vec![(from.to_vec(), Value::NoSuchObject)])
        }
    }

    /// That answer is not the device reporting it has no neighbours, and must not be handed to
    /// the server as authority to clear what it holds — the UniFi controller integration writes
    /// LLDP for these exact switches, in the same scan, in no fixed order, so treating it as
    /// authoritative made the neighbours appear and disappear from one scan to the next.
    ///
    /// Scoped to the `noSuchObject` form deliberately. An agent that instead answers by
    /// advancing into the next subtree it does implement is indistinguishable from one with an
    /// empty table, and guessing there would break neighbour removal on healthy switches.
    #[tokio::test]
    async fn an_absent_lldp_mib_is_not_authority_to_clear_neighbours() {
        let lldp = query_lldp_neighbors(&mut NoLldpMib, ip()).await.unwrap();

        assert!(lldp.records.is_empty());
        assert!(lldp.unsupported, "noSuchObject means the MIB is absent");
        // The walk itself did finish, so this is not a shortfall to warn about either.
        assert!(lldp.complete);
    }

    /// A response to a request the daemon already gave up on lands in the socket and is read by
    /// the next one, where it fails request-id validation. That is a transient belonging to the
    /// previous request, and ending the walk on it turned one slow answer into a truncated table
    /// — the pair visible in a customer log as `GET timeout` immediately followed by
    /// `RequestIdMismatch`.
    ///
    /// Re-issuing is safe because the failed read consumed the stale datagram, so the retry
    /// cannot be handed the same one again.
    #[tokio::test]
    async fn a_walk_survives_reading_one_stale_answer() {
        struct DesyncsOnce {
            answered: bool,
        }

        #[async_trait::async_trait]
        impl SnmpWalkTransport for DesyncsOnce {
            async fn walk_getbulk<'a>(
                &'a mut self,
                _from: &[u64],
                _max: u32,
            ) -> Result<WalkPage<'a>> {
                if !self.answered {
                    self.answered = true;
                    return Err(anyhow::Error::new(snmp2::Error::RequestIdMismatch)
                        .context("SNMP session desynchronized"));
                }
                // In the subtree, then the walk ends naturally on the next round.
                Ok(WalkPage::Varbinds(vec![(
                    vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 1],
                    Value::Integer(1),
                )]))
            }

            async fn walk_getnext<'a>(&'a mut self, _from: &[u64]) -> Result<Varbinds<'a>> {
                unreachable!("getbulk answers first")
            }
        }

        let mut seen = 0usize;
        let stop = walk_subtree(
            &mut DesyncsOnce { answered: false },
            ip(),
            IF_DESCR,
            |_, _| seen += 1,
        )
        .await
        .unwrap();

        assert!(
            !matches!(stop, WalkStop::Transport),
            "one stale answer should not end the walk as a transport failure, got {stop:?}"
        );
        // The exact count is an artefact of this agent repeating one OID until the
        // non-advancing guard stops it. What matters is that the retry ran and its data was
        // collected at all — before, the walk ended on the stale answer with nothing.
        assert!(seen > 0, "the retry's data should have been collected");
    }

    /// The simulator's documented failure mode, and the one a busy agent produces: a response
    /// that is perfectly valid — right request id, right community — and carries an OID belonging
    /// to an earlier request. No transport error, so the request-id retry never saw it, and the
    /// column ended there. Measured against the sim, the request-id retry alone moved nothing,
    /// which is what sent us looking at this path.
    #[tokio::test]
    async fn a_walk_survives_one_answer_meant_for_another_request() {
        /// Answers the first request with someone else's OID, then walks the column properly.
        struct AnswersLateOnce {
            page: usize,
        }

        #[async_trait::async_trait]
        impl SnmpWalkTransport for AnswersLateOnce {
            async fn walk_getbulk<'a>(
                &'a mut self,
                _from: &[u64],
                _max: u32,
            ) -> Result<WalkPage<'a>> {
                self.page += 1;
                Ok(WalkPage::Varbinds(match self.page {
                    // Below the requested base: belongs to some earlier question entirely.
                    1 => vec![(vec![1, 3, 6, 1, 2, 1, 1, 1, 0], Value::Integer(1))],
                    2 => vec![(vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 1], Value::Integer(1))],
                    3 => vec![(vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 2], Value::Integer(2))],
                    // Past the column, advancing — the natural end.
                    _ => vec![(vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 3, 1], Value::Integer(6))],
                }))
            }

            async fn walk_getnext<'a>(&'a mut self, _from: &[u64]) -> Result<Varbinds<'a>> {
                unreachable!("getbulk answers first")
            }
        }

        let mut seen = 0usize;
        let stop = walk_subtree(&mut AnswersLateOnce { page: 0 }, ip(), IF_DESCR, |_, _| {
            seen += 1
        })
        .await
        .unwrap();

        assert!(
            !matches!(stop, WalkStop::StaleResponse | WalkStop::NonAdvancingOid),
            "one misdirected answer should not end the column, got {stop:?}"
        );
        assert!(stop.is_complete(), "expected a clean end, got {stop:?}");
        assert_eq!(
            seen, 2,
            "both rows after the misdirected answer should be collected"
        );
    }

    /// Bounded, so a device answering persistently out of step is reported as truncated rather
    /// than spun on.
    #[tokio::test]
    async fn a_persistently_desynced_session_still_reports_truncated() {
        struct AlwaysDesyncs;

        #[async_trait::async_trait]
        impl SnmpWalkTransport for AlwaysDesyncs {
            async fn walk_getbulk<'a>(
                &'a mut self,
                _from: &[u64],
                _max: u32,
            ) -> Result<WalkPage<'a>> {
                Err(anyhow::Error::new(snmp2::Error::RequestIdMismatch)
                    .context("SNMP session desynchronized"))
            }

            async fn walk_getnext<'a>(&'a mut self, _from: &[u64]) -> Result<Varbinds<'a>> {
                unreachable!("getbulk answers first")
            }
        }

        let stop = walk_subtree(&mut AlwaysDesyncs, ip(), IF_DESCR, |_, _| {})
            .await
            .unwrap();
        assert!(stop.is_truncation(), "got {stop:?}");
    }

    /// The other side of the rule, and the one that must keep working: a switch that *has*
    /// LLDP-MIB and reports no neighbours is saying there are none, so the server should clear
    /// the rows it holds. Its columns end by advancing past the table.
    #[tokio::test]
    async fn an_implemented_but_empty_lldp_table_stays_authoritative() {
        // FakeAgent answers every walk with the next row it holds, leaving the LLDP subtree by
        // advancing rather than by noSuchObject — the shape this rule must not catch.
        let mut agent = FakeAgent::new(&FakeAgent::omada());

        let lldp = query_lldp_neighbors(&mut agent, ip()).await.unwrap();

        assert!(lldp.records.is_empty());
        assert!(
            !lldp.unsupported,
            "a table walked past is implemented and empty, not absent"
        );
        assert!(lldp.complete);
    }

    /// `lldpLocPortId` under subtype 3 is the port's MAC, sent either as six raw octets or —
    /// on firmware that formats it itself — as text. Neither reached the resolver: the column
    /// was read only as a string, so the octets decoded to nothing and the text to something
    /// that matches no interface name. Both must arrive as the same address.
    ///
    /// The description column is walked here too; it was not collected at all before, and on
    /// this vendor it is the only column that names the interface.
    #[tokio::test]
    async fn a_mac_port_id_is_read_from_either_encoding_alongside_its_description() {
        const SUBTYPE: &str = "1.0.8802.1.1.2.1.3.7.1.2";
        const PORT_ID: &str = "1.0.8802.1.1.2.1.3.7.1.3";
        const PORT_DESC: &str = "1.0.8802.1.1.2.1.3.7.1.4";

        let mut agent = FakeAgent::new(&[
            (&format!("{SUBTYPE}.10"), Canned::Int(3)),
            (
                &format!("{PORT_ID}.10"),
                Canned::Bytes(&[2, 0, 0, 0, 0, 0xEA]),
            ),
            (&format!("{PORT_DESC}.10"), Canned::Str("100-T eth10")),
            (&format!("{SUBTYPE}.11"), Canned::Int(3)),
            (&format!("{PORT_ID}.11"), Canned::Str("02:00:00:00:00:e9")),
            (&format!("{PORT_DESC}.11"), Canned::Str("100-T eth9")),
        ]);

        let ports = query_lldp_local_ports(&mut agent, ip())
            .await
            .unwrap()
            .records;

        assert_eq!(
            ports[&10].port_id_mac,
            Some(mac_address::MacAddress::new([2, 0, 0, 0, 0, 0xEA])),
            "six raw octets are the port's address"
        );
        assert_eq!(
            ports[&11].port_id_mac,
            Some(mac_address::MacAddress::new([2, 0, 0, 0, 0, 0xE9])),
            "the same address written as text is the same address"
        );
        assert_eq!(ports[&10].port_desc.as_deref(), Some("100-T eth10"));
    }
}

/// GH #674: an agent whose table rows are not in ascending OID order.
///
/// Firmware that stores a table unsorted and iterates it positionally answers GETNEXT with
/// whatever row comes next *in its own order*. That is what makes `snmpwalk` stop with "OID not
/// increasing" while `snmpbulkwalk -Cc` reads the same table in full: the rows are real and
/// retrievable, and only a client that insists every step ascend refuses them.
#[cfg(test)]
mod out_of_order_tests {
    use super::*;

    const ARP_IF_INDEX: &str = "1.3.6.1.2.1.4.22.1.1";
    const ARP_PHYS: &str = "1.3.6.1.2.1.4.22.1.2";
    const ARP_NET: &str = "1.3.6.1.2.1.4.22.1.3";
    const ARP_TYPE: &str = "1.3.6.1.2.1.4.22.1.4";

    fn ip() -> IpAddr {
        "192.0.2.1".parse().unwrap()
    }

    fn oid(s: &str) -> Vec<u64> {
        s.split('.').map(|p| p.parse().unwrap()).collect()
    }

    enum Cell {
        Int(i64),
        Bytes(Vec<u8>),
        Ip([u8; 4]),
    }

    /// An agent that iterates its rows in the order it was given them, not in OID order.
    struct ScrambledAgent {
        seq: Vec<(Vec<u64>, Cell)>,
    }

    impl ScrambledAgent {
        fn page(&self, from: &[u64], max: usize) -> Varbinds<'_> {
            let start = match self.seq.iter().position(|(o, _)| o.as_slice() == from) {
                Some(i) => i + 1,
                // A bare column base names no row of its own. A real agent answers it with the
                // first row it holds beyond that point — which, iterating its own order, need
                // not be the numerically smallest one.
                None => self
                    .seq
                    .iter()
                    .position(|(o, _)| o.as_slice() > from)
                    .unwrap_or(self.seq.len()),
            };
            let page: Varbinds<'_> = self.seq[start..]
                .iter()
                .take(max)
                .map(|(o, cell)| {
                    let value = match cell {
                        Cell::Int(i) => Value::Integer(*i),
                        Cell::Bytes(b) => Value::OctetString(b),
                        Cell::Ip(a) => Value::IpAddress(*a),
                    };
                    (o.clone(), value)
                })
                .collect();
            if page.is_empty() {
                return vec![(from.to_vec(), Value::EndOfMibView)];
            }
            page
        }
    }

    #[async_trait::async_trait]
    impl SnmpWalkTransport for ScrambledAgent {
        async fn walk_getbulk<'a>(&'a mut self, from: &[u64], max: u32) -> Result<WalkPage<'a>> {
            Ok(WalkPage::Varbinds(self.page(from, max as usize)))
        }
        async fn walk_getnext<'a>(&'a mut self, from: &[u64]) -> Result<Varbinds<'a>> {
            Ok(self.page(from, 1))
        }
    }

    /// Host octets in the order the agent hands them out: evens first, then odds. The point is
    /// only that a later page ends lower than an earlier one did, which is what a strictly
    /// ascending walk cannot survive. `HOSTS` is sized so that happens on a full second page.
    fn scrambled_hosts() -> Vec<u8> {
        let evens = (1..=45u8).filter(|n| n % 2 == 0);
        let odds = (1..=45u8).filter(|n| n % 2 == 1);
        evens.chain(odds).collect()
    }

    /// A complete four-column ARP table, every column served in the scrambled order.
    fn scrambled_arp() -> ScrambledAgent {
        let mut seq = Vec::new();
        for (column, _) in [
            (ARP_IF_INDEX, 0),
            (ARP_PHYS, 1),
            (ARP_NET, 2),
            (ARP_TYPE, 3),
        ] {
            for host in scrambled_hosts() {
                let key = format!("{column}.3.192.0.2.{host}");
                let cell = match column {
                    ARP_PHYS => Cell::Bytes(vec![0x00, 0x11, 0x22, 0x33, 0x44, host]),
                    ARP_NET => Cell::Ip([192, 0, 2, host]),
                    ARP_TYPE => Cell::Int(3),
                    _ => Cell::Int(3),
                };
                seq.push((oid(&key), cell));
            }
        }
        ScrambledAgent { seq }
    }

    /// The defect itself: rows that go backwards are still rows. A walk that refuses them reads
    /// part of the table and calls the rest absent, which is what emptied the reporter's scan.
    #[tokio::test]
    async fn a_table_served_out_of_order_is_read_in_full() {
        let mut agent = scrambled_arp();

        let entries = query_arp_table(&mut agent, ip()).await.unwrap().records;

        assert_eq!(
            entries.len(),
            45,
            "every ARP row the device holds must be collected, whatever order it serves them in"
        );
    }

    /// The reporter's symptom was `count=0`, not a short count — and an ordering fault alone does
    /// not explain that, because rows already passed to the collector are kept. This is what does:
    /// the ARP row is a join across four columns and needs all of them, so one column coming up
    /// empty discards every row the other three read in full.
    ///
    /// The join is right to insist — an ARP entry with no MAC is not usable — so the fix is not to
    /// relax it but to stop the loss being silent (`SnmpWalkGroup::ArpTable`).
    #[tokio::test]
    async fn one_empty_column_discards_every_row_the_others_read() {
        let mut agent = scrambled_arp();
        // A device that answers the other three columns and holds nothing under physAddress.
        agent.seq.retain(|(o, _)| !o.starts_with(&oid(ARP_PHYS)));

        let entries = query_arp_table(&mut agent, ip()).await.unwrap().records;

        assert!(
            entries.is_empty(),
            "the join drops rows with no MAC, so the collection reports nothing at all"
        );
    }

    /// An agent that serves a fixed script regardless of what was asked, so a page can be
    /// re-delivered exactly as a real one does when the walk re-asks.
    struct ScriptedAgent {
        pages: std::collections::VecDeque<Varbinds<'static>>,
    }

    #[async_trait::async_trait]
    impl SnmpWalkTransport for ScriptedAgent {
        async fn walk_getbulk<'a>(&'a mut self, _from: &[u64], _max: u32) -> Result<WalkPage<'a>> {
            Ok(WalkPage::Varbinds(
                self.pages.pop_front().unwrap_or_default(),
            ))
        }
        async fn walk_getnext<'a>(&'a mut self, _from: &[u64]) -> Result<Varbinds<'a>> {
            Ok(self.pages.pop_front().unwrap_or_default())
        }
    }

    /// A page that ends in a response belonging to another question is re-asked, and the rows
    /// ahead of that response on the same page have already reached the collector. The cursor has
    /// not moved, so the agent serves them again — which used to append a second copy of every
    /// VLAN and every per-port membership, the two collectors that push rather than key by index.
    #[tokio::test]
    async fn re_asking_a_page_does_not_deliver_its_rows_twice() {
        const BASE: &str = "1.3.6.1.2.1.2.2.1.2";
        let row = |oid_str: &str| (oid(oid_str), Value::Integer(1));
        // The trailing OID is below the base and outside it: a leftover answer to an earlier
        // question, which is what triggers the re-ask. `Value` is not `Clone`, so the page the
        // agent re-delivers is built a second time rather than copied.
        let interrupted = || {
            vec![
                row("1.3.6.1.2.1.2.2.1.2.1"),
                row("1.3.6.1.2.1.2.2.1.2.2"),
                row("1.3.6.1.2.1.2.2.1.1.9"),
            ]
        };
        let mut agent = ScriptedAgent {
            pages: [
                interrupted(),
                interrupted(),
                vec![row("1.3.6.1.2.1.2.2.1.3.1")],
            ]
            .into_iter()
            .collect(),
        };

        let mut suffixes = Vec::new();
        walk_subtree(&mut agent, ip(), BASE, |suffix, _v| {
            suffixes.push(suffix.to_vec())
        })
        .await
        .unwrap();

        assert_eq!(
            suffixes,
            vec![vec![1], vec![2]],
            "each row must reach the collector once, however many times the page is served"
        );
    }

    /// Tolerating rows that go backwards removes the ordering guarantee that used to bound the
    /// walk, so something else has to. An agent that never repeats itself and never leaves the
    /// subtree cannot be told from a very large table, and only the entry cap ends it.
    #[tokio::test]
    async fn an_agent_that_never_repeats_still_stops_at_the_entry_cap() {
        /// Answers every request with rows it has never sent before, for ever.
        struct EndlessAgent {
            next: u64,
        }

        #[async_trait::async_trait]
        impl SnmpWalkTransport for EndlessAgent {
            async fn walk_getbulk<'a>(
                &'a mut self,
                _from: &[u64],
                max: u32,
            ) -> Result<WalkPage<'a>> {
                let page = (0..max as u64)
                    .map(|i| {
                        (
                            oid(&format!("1.3.6.1.2.1.2.2.1.2.{}", self.next + i)),
                            Value::Integer(1),
                        )
                    })
                    .collect();
                self.next += max as u64;
                Ok(WalkPage::Varbinds(page))
            }
            async fn walk_getnext<'a>(&'a mut self, _from: &[u64]) -> Result<Varbinds<'a>> {
                unreachable!("the walk uses getbulk here")
            }
        }

        let mut agent = EndlessAgent { next: 1 };
        let mut count = 0usize;
        let stop = walk_subtree(&mut agent, ip(), "1.3.6.1.2.1.2.2.1.2", |_s, _v| count += 1)
            .await
            .unwrap();

        assert_eq!(count, MAX_WALK_ENTRIES);
        assert!(!stop.is_complete(), "a capped walk is not a finished one");
    }
}
