use crate::models::*;
use ipnet::IpNet;
use std::fmt::Debug;
use std::net::IpAddr;

/// Network Layer Reachability Information
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
pub struct Nlri {
    pub afi: Afi,
    pub safi: Safi,
    pub next_hop: Option<NextHopAddress>,
    /// Traditional IP prefixes for unicast/multicast
    /// Also used for SAFI 4 withdrawals (RFC 8277 withdrawals carry no label semantics)
    /// [`NetworkPrefix`] has a manual serde impl (string or `{prefix, path_id}`).
    #[cfg_attr(
        feature = "ts-rs",
        ts(type = "(string | { prefix: string; path_id: number })[]")
    )]
    pub prefixes: Vec<NetworkPrefix>,
    /// MPLS-labeled IP prefixes (SAFI 4 announcements only) - RFC 3107/8277
    /// Withdrawals are routed to `prefixes`, not here
    #[cfg_attr(feature = "ts-rs", ts(type = "Record<string, unknown>[] | null"))]
    #[cfg_attr(feature = "serde", serde(default))]
    pub labeled_prefixes: Option<Vec<LabeledNetworkPrefix>>,
    /// Link-State NLRI data - RFC 7752
    #[cfg_attr(feature = "ts-rs", ts(type = "Record<string, unknown>[] | null"))]
    #[cfg_attr(feature = "serde", serde(default))]
    pub link_state_nlris: Option<Vec<crate::models::bgp::linkstate::LinkStateNlri>>,
    /// Flow-Spec NLRI data - RFC 8955/8956
    #[cfg_attr(feature = "ts-rs", ts(type = "Record<string, unknown>[] | null"))]
    #[cfg_attr(feature = "serde", serde(default))]
    pub flowspec_nlris: Option<Vec<crate::models::bgp::flowspec::FlowSpecNlri>>,
    /// EVPN NLRI data - RFC 7432 (AFI 25, SAFI 70)
    #[cfg_attr(feature = "ts-rs", ts(type = "Record<string, unknown>[] | null"))]
    #[cfg_attr(feature = "serde", serde(default))]
    pub evpn_nlris: Option<Vec<crate::models::bgp::evpn::EvpnNlri>>,
    /// Classful Transport NLRI data - RFC 9832 (AFI 1/2, SAFI 76)
    #[cfg_attr(feature = "ts-rs", ts(type = "Record<string, unknown>[] | null"))]
    #[cfg_attr(feature = "serde", serde(default))]
    pub ct_nlris: Option<Vec<ClassfulTransportNlri>>,
}

/// Classful Transport NLRI entry - RFC 9832 §6.1 (RFC 8277 §2 encoding).
///
/// The NLRI prefix is an 8-octet Route Distinguisher followed by an IPv4 or
/// IPv6 prefix, preceded by an MPLS label stack. With ADD-PATH a 4-octet path
/// identifier precedes the entry.
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ClassfulTransportNlri {
    /// Route Distinguisher (8 octets)
    pub route_distinguisher: RouteDistinguisher,
    /// MPLS label stack, ordered from top to bottom
    pub labels: smallvec::SmallVec<[MplsLabel; 2]>,
    /// Transport endpoint prefix
    pub prefix: ipnet::IpNet,
    /// ADD-PATH path identifier (RFC 7911)
    pub path_id: Option<u32>,
    /// RFC 8277 §2.4 compatibility field carried by an MP_UNREACH_NLRI
    /// withdrawal entry (3 octets); `None` for reachable NLRIs, which carry a
    /// label stack instead.
    #[cfg_attr(feature = "serde", serde(default))]
    pub withdrawal_compat: Option<[u8; 3]>,
}

impl Nlri {
    /// Returns true if this NLRI refers to the IPv4 address space.
    pub const fn is_ipv4(&self) -> bool {
        matches!(self.afi, Afi::Ipv4)
    }

    /// Returns true if this NLRI refers to the IPv6 address space.
    pub const fn is_ipv6(&self) -> bool {
        matches!(self.afi, Afi::Ipv6)
    }

    /// Returns true if this NLRI refers to Link-State information.
    pub const fn is_link_state(&self) -> bool {
        matches!(self.afi, Afi::LinkState)
    }

    /// Returns true if this NLRI refers to Flow-Spec information.
    pub const fn is_flowspec(&self) -> bool {
        matches!(self.safi, Safi::FlowSpec | Safi::FlowSpecL3Vpn)
    }

    /// Returns true if this NLRI refers to EVPN (AFI 25, SAFI 70).
    pub const fn is_evpn(&self) -> bool {
        matches!(self.afi, Afi::L2vpn) && matches!(self.safi, Safi::Evpn)
    }

    /// Returns true if this NLRI refers to MPLS-labeled prefixes (SAFI 4).
    pub const fn is_mpls_labeled(&self) -> bool {
        matches!(self.safi, Safi::MplsLabel)
    }

    /// Returns true if this NLRI refers to Classful Transport prefixes (SAFI 76).
    pub const fn is_classful_transport(&self) -> bool {
        matches!(self.safi, Safi::ClassfulTransport)
    }

    /// Returns true when this NLRI carries no reachability information in any
    /// family, which is the shape of an MP_UNREACH end-of-RIB marker.
    pub fn is_empty(&self) -> bool {
        self.prefixes.is_empty()
            && self.labeled_prefixes.as_ref().is_none_or(|p| p.is_empty())
            && self.link_state_nlris.as_ref().is_none_or(|n| n.is_empty())
            && self.flowspec_nlris.as_ref().is_none_or(|n| n.is_empty())
            && self.evpn_nlris.as_ref().is_none_or(|n| n.is_empty())
            && self.ct_nlris.as_ref().is_none_or(|n| n.is_empty())
    }

    /// Returns true if this NLRI refers to reachable prefixes
    pub const fn is_reachable(&self) -> bool {
        self.next_hop.is_some()
    }

    /// Get the address of the next hop indicated by this NLRI, resolving
    /// RFC 2545 pairs by scope via [`NextHopAddress::global_addr`].
    ///
    /// Panics if used on a unreachable NLRI message (ie. there is no next hop).
    pub const fn next_hop_addr(&self) -> IpAddr {
        match self.next_hop {
            Some(next_hop) => next_hop.global_addr(),
            None => panic!("unreachable NLRI"),
        }
    }

    pub fn new_reachable(prefix: NetworkPrefix, next_hop: Option<IpAddr>) -> Nlri {
        let next_hop = next_hop.map(NextHopAddress::from);
        let afi = match prefix.prefix {
            IpNet::V4(_) => Afi::Ipv4,
            IpNet::V6(_) => Afi::Ipv6,
        };
        let safi = Safi::Unicast;
        Nlri {
            afi,
            safi,
            next_hop,
            prefixes: vec![prefix],
            labeled_prefixes: None,
            link_state_nlris: None,
            flowspec_nlris: None,
            evpn_nlris: None,
            ct_nlris: None,
        }
    }

    pub fn new_unreachable(prefix: NetworkPrefix) -> Nlri {
        let afi = match prefix.prefix {
            IpNet::V4(_) => Afi::Ipv4,
            IpNet::V6(_) => Afi::Ipv6,
        };
        let safi = Safi::Unicast;
        Nlri {
            afi,
            safi,
            next_hop: None,
            prefixes: vec![prefix],
            labeled_prefixes: None,
            link_state_nlris: None,
            flowspec_nlris: None,
            evpn_nlris: None,
            ct_nlris: None,
        }
    }

    pub fn new_link_state_reachable(
        next_hop: Option<IpAddr>,
        safi: Safi,
        nlri_list: Vec<crate::models::bgp::linkstate::LinkStateNlri>,
    ) -> Nlri {
        Self::new_link_state_reachable_with_next_hop(
            next_hop.map(NextHopAddress::from),
            safi,
            nlri_list,
        )
    }

    /// Create a reachable BGP-LS NLRI retaining the complete MP_REACH next
    /// hop, including both halves of an RFC 2545 global/link-local pair.
    pub(crate) fn new_link_state_reachable_with_next_hop(
        next_hop: Option<NextHopAddress>,
        safi: Safi,
        nlri_list: Vec<crate::models::bgp::linkstate::LinkStateNlri>,
    ) -> Nlri {
        Nlri {
            afi: Afi::LinkState,
            safi,
            next_hop,
            prefixes: Vec::new(),
            labeled_prefixes: None,
            link_state_nlris: Some(nlri_list),
            flowspec_nlris: None,
            evpn_nlris: None,
            ct_nlris: None,
        }
    }

    pub fn new_link_state_unreachable(
        safi: Safi,
        nlri_list: Vec<crate::models::bgp::linkstate::LinkStateNlri>,
    ) -> Nlri {
        Nlri {
            afi: Afi::LinkState,
            safi,
            next_hop: None,
            prefixes: Vec::new(),
            labeled_prefixes: None,
            link_state_nlris: Some(nlri_list),
            flowspec_nlris: None,
            evpn_nlris: None,
            ct_nlris: None,
        }
    }

    /// Create a new Flow-Spec reachable NLRI
    pub fn new_flowspec_reachable(
        afi: Afi,
        safi: Safi,
        next_hop: Option<IpAddr>,
        flowspec_nlris: Vec<crate::models::bgp::flowspec::FlowSpecNlri>,
    ) -> Nlri {
        let next_hop = next_hop.map(NextHopAddress::from);
        Nlri {
            afi,
            safi,
            next_hop,
            prefixes: Vec::new(),
            labeled_prefixes: None,
            link_state_nlris: None,
            flowspec_nlris: Some(flowspec_nlris),
            evpn_nlris: None,
            ct_nlris: None,
        }
    }

    /// Create a new Flow-Spec unreachable NLRI
    pub fn new_flowspec_unreachable(
        afi: Afi,
        safi: Safi,
        flowspec_nlris: Vec<crate::models::bgp::flowspec::FlowSpecNlri>,
    ) -> Nlri {
        Nlri {
            afi,
            safi,
            next_hop: None,
            prefixes: Vec::new(),
            labeled_prefixes: None,
            link_state_nlris: None,
            flowspec_nlris: Some(flowspec_nlris),
            evpn_nlris: None,
            ct_nlris: None,
        }
    }

    /// Create a new MPLS-labeled reachable NLRI (SAFI 4) - RFC 3107/8277
    pub fn new_labeled_reachable(
        afi: Afi,
        next_hop: Option<IpAddr>,
        labeled_prefixes: Vec<LabeledNetworkPrefix>,
    ) -> Nlri {
        let next_hop = next_hop.map(NextHopAddress::from);
        Nlri {
            afi,
            safi: Safi::MplsLabel,
            next_hop,
            prefixes: Vec::new(),
            labeled_prefixes: Some(labeled_prefixes),
            link_state_nlris: None,
            flowspec_nlris: None,
            evpn_nlris: None,
            ct_nlris: None,
        }
    }

    /// Create a new EVPN reachable NLRI (AFI 25 / SAFI 70) - RFC 7432
    pub fn new_evpn_reachable(
        next_hop: Option<IpAddr>,
        nlri_list: Vec<crate::models::bgp::evpn::EvpnNlri>,
    ) -> Nlri {
        let next_hop = next_hop.map(NextHopAddress::from);
        Nlri {
            afi: Afi::L2vpn,
            safi: Safi::Evpn,
            next_hop,
            prefixes: Vec::new(),
            labeled_prefixes: None,
            link_state_nlris: None,
            flowspec_nlris: None,
            evpn_nlris: Some(nlri_list),
            ct_nlris: None,
        }
    }

    /// Create a new EVPN unreachable NLRI (AFI 25 / SAFI 70) - RFC 7432
    pub fn new_evpn_unreachable(nlri_list: Vec<crate::models::bgp::evpn::EvpnNlri>) -> Nlri {
        Nlri {
            afi: Afi::L2vpn,
            safi: Safi::Evpn,
            next_hop: None,
            prefixes: Vec::new(),
            labeled_prefixes: None,
            link_state_nlris: None,
            flowspec_nlris: None,
            evpn_nlris: Some(nlri_list),
            ct_nlris: None,
        }
    }

    /// Create a new MPLS-labeled unreachable NLRI (SAFI 4) - RFC 3107/8277
    /// Note: Withdrawals use standard prefixes (no label semantics per RFC 8277 §2.4)
    pub fn new_labeled_unreachable(afi: Afi, prefixes: Vec<NetworkPrefix>) -> Nlri {
        Nlri {
            afi,
            safi: Safi::MplsLabel,
            next_hop: None,
            prefixes,
            labeled_prefixes: None,
            link_state_nlris: None,
            flowspec_nlris: None,
            evpn_nlris: None,
            ct_nlris: None,
        }
    }

    /// Create a new Classful Transport reachable NLRI (SAFI 76) - RFC 9832.
    pub fn new_classful_transport_reachable(
        afi: Afi,
        next_hop: Option<IpAddr>,
        ct_nlris: Vec<ClassfulTransportNlri>,
    ) -> Nlri {
        let next_hop = next_hop.map(NextHopAddress::from);
        Nlri {
            afi,
            safi: Safi::ClassfulTransport,
            next_hop,
            prefixes: Vec::new(),
            labeled_prefixes: None,
            link_state_nlris: None,
            flowspec_nlris: None,
            evpn_nlris: None,
            ct_nlris: Some(ct_nlris),
        }
    }

    /// Create a new Classful Transport unreachable NLRI (SAFI 76) - RFC 9832.
    pub fn new_classful_transport_unreachable(
        afi: Afi,
        ct_nlris: Vec<ClassfulTransportNlri>,
    ) -> Nlri {
        Nlri {
            afi,
            safi: Safi::ClassfulTransport,
            next_hop: None,
            prefixes: Vec::new(),
            labeled_prefixes: None,
            link_state_nlris: None,
            flowspec_nlris: None,
            evpn_nlris: None,
            ct_nlris: Some(ct_nlris),
        }
    }
}

/// Iterator over all prefixes in the NLRI.
///
/// **Note**: This iterator intentionally flattens both traditional prefixes and
/// labeled prefixes into `IpNet`, discarding MPLS labels and path IDs. This preserves
/// backward compatibility for users expecting only `IpNet`, but means label information
/// is not accessible through iteration. To access labels, use `Nlri::labeled_prefixes` directly.
impl IntoIterator for Nlri {
    type Item = IpNet;
    type IntoIter = std::vec::IntoIter<IpNet>;

    fn into_iter(self) -> Self::IntoIter {
        let mut result: Vec<IpNet> = self.prefixes.into_iter().map(|x| x.prefix).collect();

        // Include labeled prefixes (extract the inner prefix field)
        if let Some(labeled) = self.labeled_prefixes {
            for labeled_prefix in labeled {
                result.push(labeled_prefix.prefix);
            }
        }

        // Include Classful Transport endpoint prefixes
        if let Some(ct_nlris) = self.ct_nlris {
            for ct in ct_nlris {
                result.push(ct.prefix);
            }
        }

        result.into_iter()
    }
}

impl<'a> IntoIterator for &'a Nlri {
    type Item = &'a IpNet;
    type IntoIter = std::vec::IntoIter<&'a IpNet>;

    fn into_iter(self) -> Self::IntoIter {
        let mut result: Vec<&'a IpNet> = self.prefixes.iter().map(|x| &x.prefix).collect();

        // Include labeled prefixes (extract the inner prefix field)
        if let Some(ref labeled) = self.labeled_prefixes {
            for labeled_prefix in labeled {
                result.push(&labeled_prefix.prefix);
            }
        }

        // Include Classful Transport endpoint prefixes
        if let Some(ref ct_nlris) = self.ct_nlris {
            for ct in ct_nlris {
                result.push(&ct.prefix);
            }
        }

        result.into_iter()
    }
}

#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MpReachableNlri {
    afi: Afi,
    safi: Safi,
    next_hop: NextHopAddress,
    prefixes: Vec<NetworkPrefix>,
}

impl MpReachableNlri {
    pub fn new(
        afi: Afi,
        safi: Safi,
        next_hop: NextHopAddress,
        prefixes: Vec<NetworkPrefix>,
    ) -> MpReachableNlri {
        MpReachableNlri {
            afi,
            safi,
            next_hop,
            prefixes,
        }
    }
}

#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MpUnreachableNlri {
    afi: Afi,
    safi: Safi,
    prefixes: Vec<NetworkPrefix>,
}

impl MpUnreachableNlri {
    pub fn new(afi: Afi, safi: Safi, prefixes: Vec<NetworkPrefix>) -> MpUnreachableNlri {
        MpUnreachableNlri {
            afi,
            safi,
            prefixes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn nlri_is_ipv4() {
        let nlri = Nlri::new_reachable(
            NetworkPrefix::from_str("10.0.2.0/24").unwrap(),
            Some("10.0.2.1".parse().unwrap()),
        );

        assert!(nlri.is_ipv4());
    }

    #[test]
    fn nlri_is_ipv6() {
        let nlri = Nlri::new_unreachable(NetworkPrefix::from_str("2001:db8::/32").unwrap());

        assert!(nlri.is_ipv6());
    }

    #[test]
    fn nlri_is_reachable() {
        let nlri = Nlri::new_reachable(
            NetworkPrefix::from_str("10.0.2.0/24").unwrap(),
            Some("10.0.2.1".parse().unwrap()),
        );

        assert!(nlri.is_reachable());
    }

    #[test]
    #[should_panic]
    fn nlri_next_hop_addr_unreachable() {
        let nlri = Nlri::new_unreachable(NetworkPrefix::from_str("10.0.2.0/24").unwrap());

        let _ = nlri.next_hop_addr();
    }

    #[test]
    fn mp_reachable_nlri_new() {
        let next_hop_addr = IpAddr::from_str("10.0.2.1").unwrap();
        let nlri = MpReachableNlri::new(
            Afi::Ipv4,
            Safi::Unicast,
            NextHopAddress::from(next_hop_addr),
            vec![NetworkPrefix::from_str("10.0.2.0/24").unwrap()],
        );

        assert_eq!(nlri.afi, Afi::Ipv4);
        assert_eq!(nlri.safi, Safi::Unicast);
        assert_eq!(nlri.next_hop.addr(), next_hop_addr);
        assert_eq!(nlri.prefixes.len(), 1);
    }

    #[test]
    fn mp_unreachable_nlri_new() {
        let nlri = MpUnreachableNlri::new(
            Afi::Ipv4,
            Safi::Unicast,
            vec![NetworkPrefix::from_str("10.0.2.0/24").unwrap()],
        );

        assert_eq!(nlri.afi, Afi::Ipv4);
        assert_eq!(nlri.safi, Safi::Unicast);
        assert_eq!(nlri.prefixes.len(), 1);
    }

    #[test]
    fn nlri_link_state_creation() {
        use crate::models::bgp::linkstate::{LinkStateNlri, NodeDescriptor, ProtocolId};

        let node_desc = NodeDescriptor {
            autonomous_system: Some(65001),
            ..Default::default()
        };

        let ls_nlri = LinkStateNlri::new_node_nlri(ProtocolId::Ospfv2, 123456, node_desc);
        let nlri = Nlri::new_link_state_reachable(
            Some("192.168.1.1".parse().unwrap()),
            Safi::LinkState,
            vec![ls_nlri],
        );

        assert!(nlri.is_link_state());
        assert!(nlri.is_reachable());
        assert_eq!(nlri.afi, Afi::LinkState);
        assert_eq!(nlri.safi, Safi::LinkState);
    }

    #[test]
    fn nlri_link_state_unreachable() {
        use crate::models::bgp::linkstate::{LinkStateNlri, NodeDescriptor, ProtocolId};

        let node_desc = NodeDescriptor::default();
        let ls_nlri = LinkStateNlri::new_node_nlri(ProtocolId::Ospfv2, 123456, node_desc);
        let nlri = Nlri::new_link_state_unreachable(Safi::LinkState, vec![ls_nlri]);

        assert!(nlri.is_link_state());
        assert!(!nlri.is_reachable());
        assert_eq!(nlri.afi, Afi::LinkState);
        assert_eq!(nlri.safi, Safi::LinkState);
    }

    #[test]
    #[should_panic]
    fn nlri_link_state_next_hop_addr_unreachable() {
        use crate::models::bgp::linkstate::{LinkStateNlri, NodeDescriptor, ProtocolId};

        let node_desc = NodeDescriptor::default();
        let ls_nlri = LinkStateNlri::new_node_nlri(ProtocolId::Ospfv2, 123456, node_desc);
        let nlri = Nlri::new_link_state_unreachable(Safi::LinkState, vec![ls_nlri]);

        let _ = nlri.next_hop_addr();
    }

    #[test]
    fn nlri_flowspec_creation() {
        use crate::models::bgp::flowspec::{FlowSpecComponent, FlowSpecNlri};
        use std::str::FromStr;

        let component =
            FlowSpecComponent::DestinationPrefix(NetworkPrefix::from_str("192.0.2.0/24").unwrap());
        let flowspec_nlri = FlowSpecNlri::new(vec![component]);

        let nlri = Nlri::new_flowspec_reachable(
            Afi::Ipv4,
            Safi::FlowSpec,
            Some("192.0.2.1".parse().unwrap()),
            vec![flowspec_nlri],
        );

        assert!(nlri.is_flowspec());
        assert!(nlri.is_reachable());
        assert!(nlri.is_ipv4());
        assert_eq!(nlri.afi, Afi::Ipv4);
        assert_eq!(nlri.safi, Safi::FlowSpec);
        assert_eq!(nlri.prefixes.len(), 0); // Flow-Spec doesn't use traditional prefixes
        assert!(nlri.flowspec_nlris.is_some());
        assert_eq!(nlri.flowspec_nlris.as_ref().unwrap().len(), 1);
    }

    #[test]
    fn nlri_flowspec_unreachable() {
        use crate::models::bgp::flowspec::{FlowSpecComponent, FlowSpecNlri};
        use std::str::FromStr;

        let component =
            FlowSpecComponent::DestinationPrefix(NetworkPrefix::from_str("2001:db8::/32").unwrap());
        let flowspec_nlri = FlowSpecNlri::new(vec![component]);

        let nlri = Nlri::new_flowspec_unreachable(Afi::Ipv6, Safi::FlowSpec, vec![flowspec_nlri]);

        assert!(nlri.is_flowspec());
        assert!(!nlri.is_reachable());
        assert!(nlri.is_ipv6());
        assert_eq!(nlri.afi, Afi::Ipv6);
        assert_eq!(nlri.safi, Safi::FlowSpec);
        assert!(nlri.flowspec_nlris.is_some());
        assert_eq!(nlri.flowspec_nlris.as_ref().unwrap().len(), 1);
    }

    #[test]
    fn nlri_flowspec_l3vpn() {
        use crate::models::bgp::flowspec::{FlowSpecComponent, FlowSpecNlri, NumericOperator};
        use std::str::FromStr;

        let components = vec![
            FlowSpecComponent::DestinationPrefix(NetworkPrefix::from_str("10.0.0.0/8").unwrap()),
            FlowSpecComponent::IpProtocol(vec![NumericOperator::equal_to(6)]), // TCP
        ];
        let flowspec_nlri = FlowSpecNlri::new(components);

        let nlri = Nlri::new_flowspec_reachable(
            Afi::Ipv4,
            Safi::FlowSpecL3Vpn,
            None, // Flow-Spec often doesn't have next hop
            vec![flowspec_nlri],
        );

        assert!(nlri.is_flowspec());
        assert!(!nlri.is_reachable());
        assert!(nlri.is_ipv4());
        assert_eq!(nlri.safi, Safi::FlowSpecL3Vpn);
    }

    #[test]
    #[should_panic]
    fn nlri_flowspec_next_hop_addr_unreachable() {
        use crate::models::bgp::flowspec::{FlowSpecComponent, FlowSpecNlri};
        use std::str::FromStr;

        let component =
            FlowSpecComponent::DestinationPrefix(NetworkPrefix::from_str("192.0.2.0/24").unwrap());
        let flowspec_nlri = FlowSpecNlri::new(vec![component]);

        let nlri = Nlri::new_flowspec_unreachable(Afi::Ipv4, Safi::FlowSpec, vec![flowspec_nlri]);

        let _ = nlri.next_hop_addr();
    }
}
