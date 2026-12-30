//! Reserve and reconcile the IPv4 and IPv6 routing policy owned by the desktop.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use proton_pack_core::{BoxError, TUNNEL_DNS};
use serde::Deserialize;

use crate::network::{DEVICE, MARK, PROTOCOL, TABLE, owned_link, run};

const ENDPOINT_RULE: u32 = 5289;
const BROKER_RULE: u32 = 5291;
const LOCAL: &[(u32, (Ipv4Addr, u8))] = &[
    (5294, (Ipv4Addr::new(10, 0, 0, 0), 8)),
    (5296, (Ipv4Addr::new(172, 16, 0, 0), 12)),
    (5298, (Ipv4Addr::new(192, 168, 0, 0), 16)),
    (5300, (Ipv4Addr::new(169, 254, 0, 0), 16)),
];

#[derive(Deserialize)]
struct Route {
    table: Option<String>,
    dst: String,
    dev: Option<String>,
    protocol: Option<String>,
    #[serde(rename = "type")]
    kind: String,
}

pub(super) fn check_route_table() -> Result<(), BoxError> {
    let output = run(
        "ip",
        &["-j", "-N", "-d", "-4", "route", "show", "table", "all"],
    )?;
    let routes: Vec<Route> = serde_json::from_str(&output)?;
    let mut reserved = routes
        .iter()
        .filter(|route| route.table.as_deref() == Some(TABLE));
    if let Some(route) = reserved.next()
        && (reserved.next().is_some()
            || route.dst != "default"
            || !matches!(route.kind.as_str(), "1" | "unicast")
            || route.protocol.as_deref() != Some(PROTOCOL)
            || route.dev.as_deref() != Some(DEVICE)
            || !owned_link()?)
    {
        return Err("The routing table reserved for Proton Pack is already in use.".into());
    }
    Ok(())
}

#[derive(Deserialize)]
struct Rule {
    priority: u32,
    protocol: Option<String>,
    iif: Option<String>,
    src: Option<String>,
    dst: Option<String>,
    dstlen: Option<u8>,
    table: Option<String>,
    action: Option<String>,
    fwmark: Option<String>,
    suppress_prefixlen: Option<u8>,
    #[serde(flatten)]
    extra: serde_json::Map<String, serde_json::Value>,
}

struct RuleSpec {
    priority: u32,
    destination: Option<(IpAddr, u8)>,
    table: Option<&'static str>,
    mark: Option<&'static str>,
    suppress_default: bool,
}

impl RuleSpec {
    fn accepts(&self, rule: &Rule, host_prefix: u8) -> bool {
        let dynamic = matches!(self.priority, ENDPOINT_RULE | BROKER_RULE);
        let destination_matches = match (self.destination, rule.dst.as_deref()) {
            (None, None) => !dynamic,
            (_, Some(address)) if dynamic => {
                address.parse::<Ipv4Addr>().is_ok() && rule.dstlen.unwrap_or(32) == 32
            }
            (Some((expected, prefix)), Some(address)) => {
                address.parse::<IpAddr>() == Ok(expected)
                    && rule.dstlen.unwrap_or(host_prefix) == prefix
            }
            _ => false,
        };
        rule.protocol.as_deref() == Some(PROTOCOL)
            && rule.iif.as_deref() == Some("lo")
            && rule.src.as_deref() == Some("all")
            && destination_matches
            && rule.table.as_deref() == self.table
            && match rule.action.as_deref() {
                None => self.table.is_some(),
                Some("7" | "unreachable") => self.table.is_none(),
                _ => false,
            }
            && rule.fwmark.as_deref() == self.mark
            && rule.suppress_prefixlen == self.suppress_default.then_some(0)
            && rule.extra.is_empty()
    }

    fn change(
        &self,
        family: &str,
        host_prefix: u8,
        operation: &str,
        rule: Option<&Rule>,
    ) -> Result<(), BoxError> {
        let priority = self.priority.to_string();
        let mut args = vec![family, "rule", operation, "pref", &priority, "iif", "lo"];
        let destination = if let Some(rule) = rule {
            rule.dst
                .as_ref()
                .map(|dst| format!("{dst}/{}", rule.dstlen.unwrap_or(host_prefix)))
        } else {
            self.destination
                .map(|(dst, prefix)| format!("{dst}/{prefix}"))
        };
        if let Some(destination) = &destination {
            args.extend(["to", destination]);
        }
        if let Some(mark) = self.mark {
            args.extend(["fwmark", mark]);
        }
        if let Some(table) = self.table {
            args.extend(["lookup", table]);
        } else {
            args.push("unreachable");
        }
        if self.suppress_default {
            args.extend(["suppress_prefixlength", "0"]);
        }
        args.extend(["protocol", PROTOCOL]);
        run("ip", &args)?;
        Ok(())
    }
}

pub(super) fn reconcile_endpoint(endpoint: Option<Ipv4Addr>) -> Result<(), BoxError> {
    let rule = RuleSpec {
        priority: ENDPOINT_RULE,
        destination: endpoint.map(|address| (address.into(), 32)),
        table: Some("254"),
        mark: None,
        suppress_default: false,
    };
    reconcile("-4", &[rule], endpoint.is_some(), true)?;
    Ok(())
}

pub(super) fn reconcile_rules(broker: Option<Ipv4Addr>, apply: bool) -> Result<(), BoxError> {
    let main = Some("254"); // RT_TABLE_MAIN in numeric iproute2 output.
    let dns = Some((TUNNEL_DNS.parse().expect("fixed IPv4 resolver"), 32));
    let mut specifications = vec![
        RuleSpec {
            priority: 5290,
            destination: None,
            table: main,
            mark: Some(MARK),
            suppress_default: false,
        },
        RuleSpec {
            priority: BROKER_RULE,
            destination: broker.map(|address| (address.into(), 32)),
            table: main,
            mark: None,
            suppress_default: false,
        },
        RuleSpec {
            priority: 5292,
            destination: dns,
            table: Some(TABLE),
            mark: None,
            suppress_default: false,
        },
        RuleSpec {
            priority: 5293,
            destination: dns,
            table: None,
            mark: None,
            suppress_default: false,
        },
    ];
    for &(priority, (address, prefix)) in LOCAL {
        for (offset, table) in [(0, main), (1, None)] {
            specifications.push(RuleSpec {
                priority: priority + offset,
                destination: Some((address.into(), prefix)),
                table,
                mark: None,
                suppress_default: offset == 0,
            });
        }
    }
    for (priority, table) in [(5302, Some(TABLE)), (5303, None)] {
        specifications.push(RuleSpec {
            priority,
            destination: None,
            table,
            mark: None,
            suppress_default: false,
        });
    }
    reconcile("-4", &specifications, broker.is_some(), apply)?;
    Ok(())
}

pub(super) fn reconcile_ipv6(enabled: bool, apply: bool) -> Result<bool, BoxError> {
    let local = |priority, hextet, prefix| RuleSpec {
        priority,
        destination: Some((Ipv6Addr::new(hextet, 0, 0, 0, 0, 0, 0, 0).into(), prefix)),
        table: Some("254"),
        mark: None,
        suppress_default: true,
    };
    reconcile(
        "-6",
        &[
            local(5294, 0xfc00, 7),
            local(5296, 0xfe80, 10),
            local(5298, 0xff02, 16),
            RuleSpec {
                priority: 5303,
                destination: None,
                table: None,
                mark: None,
                suppress_default: false,
            },
        ],
        enabled,
        apply,
    )
}

fn reconcile(
    family: &str,
    specifications: &[RuleSpec],
    enabled: bool,
    apply: bool,
) -> Result<bool, BoxError> {
    let output = run("ip", &["-j", "-N", "-d", family, "rule", "show"])?;
    let rules: Vec<Rule> = serde_json::from_str(&output)?;
    let host_prefix = if family == "-4" { 32 } else { 128 };
    let mut present = Vec::new();
    for spec in specifications {
        let mut at_priority = rules.iter().filter(|rule| rule.priority == spec.priority);
        let first = at_priority.next();
        if enabled
            && let Some(rule) = first
            && (!spec.accepts(rule, host_prefix) || at_priority.next().is_some())
        {
            return Err("A routing priority reserved for Proton Pack is already in use.".into());
        }
        // While turning off, remove only a single exact owned rule per reserved priority.
        if !enabled {
            let mut matching = first
                .into_iter()
                .chain(at_priority)
                .filter(|rule| spec.accepts(rule, host_prefix));
            let exact = matching.next();
            if matching.next().is_some() {
                return Err("There are duplicate Proton Pack routing rules.".into());
            }
            present.push(exact);
        } else {
            present.push(first);
        }
    }
    if !apply {
        return Ok(present.iter().all(Option::is_some));
    }
    for (spec, rule) in specifications.iter().zip(present) {
        let current_address = rule
            .and_then(|rule| rule.dst.as_deref())
            .and_then(|dst| dst.parse().ok());
        let replace = enabled
            && matches!(spec.priority, ENDPOINT_RULE | BROKER_RULE)
            && current_address != spec.destination.map(|(address, _)| address);
        if let Some(rule) = rule
            && (!enabled || replace)
        {
            spec.change(family, host_prefix, "del", Some(rule))?;
        }
        if enabled && (rule.is_none() || replace) {
            spec.change(family, host_prefix, "add", None)?;
        }
    }
    Ok(true)
}
