//! BGP attribute structs
mod aspath;
mod nlri;
mod origin;

use crate::models::network::*;
use bitflags::bitflags;
use bytes::Bytes;
use num_enum::{FromPrimitive, IntoPrimitive};
use std::cmp::Ordering;
use std::iter::{FromIterator, Map};
use std::net::IpAddr;
use std::slice::Iter;
use std::vec::IntoIter;

use crate::error::{BgpValidationWarning, ValidationAction};
use crate::models::*;

pub use aspath::*;
pub use nlri::*;
pub use origin::*;

bitflags! {
    /// The high-order bit (bit 0) of the Attribute Flags octet is the
    /// Optional bit.  It defines whether the attribute is optional (if
    /// set to 1) or well-known (if set to 0).
    ///
    /// The second high-order bit (bit 1) of the Attribute Flags octet
    /// is the Transitive bit.  It defines whether an optional
    /// attribute is transitive (if set to 1) or non-transitive (if set
    /// to 0).
    ///
    /// For well-known attributes, the Transitive bit MUST be set to 1.
    /// (See Section 5 for a discussion of transitive attributes.)
    ///
    /// The third high-order bit (bit 2) of the Attribute Flags octet
    /// is the Partial bit.  It defines whether the information
    /// contained in the optional transitive attribute is partial (if
    /// set to 1) or complete (if set to 0).  For well-known attributes
    /// and for optional non-transitive attributes, the Partial bit
    /// MUST be set to 0.
    ///
    /// The fourth high-order bit (bit 3) of the Attribute Flags octet
    /// is the Extended Length bit.  It defines whether the Attribute
    /// Length is one octet (if set to 0) or two octets (if set to 1).
    #[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
    #[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
    pub struct AttrFlags: u8 {
        const OPTIONAL   = 0b10000000;
        const TRANSITIVE = 0b01000000;
        const PARTIAL    = 0b00100000;
        const EXTENDED   = 0b00010000;
    }
}

/// Attribute types.
///
/// All attributes currently defined and not Unassigned or Deprecated are included here.
/// To see the full list, check out IANA at:
/// <https://www.iana.org/assignments/bgp-parameters/bgp-parameters.xhtml#bgp-parameters-2>
#[allow(non_camel_case_types)]
#[derive(Debug, PartialEq, Eq, Hash, Copy, Clone, FromPrimitive, IntoPrimitive)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
#[repr(u8)]
pub enum AttrType {
    RESERVED = 0,
    ORIGIN = 1,
    AS_PATH = 2,
    NEXT_HOP = 3,
    MULTI_EXIT_DISCRIMINATOR = 4,
    LOCAL_PREFERENCE = 5,
    ATOMIC_AGGREGATE = 6,
    AGGREGATOR = 7,
    COMMUNITIES = 8,
    /// <https://tools.ietf.org/html/rfc4456>
    ORIGINATOR_ID = 9,
    CLUSTER_LIST = 10,
    /// <https://tools.ietf.org/html/rfc4760>
    MP_REACHABLE_NLRI = 14,
    MP_UNREACHABLE_NLRI = 15,
    /// <https://datatracker.ietf.org/doc/html/rfc4360>
    EXTENDED_COMMUNITIES = 16,
    AS4_PATH = 17,
    AS4_AGGREGATOR = 18,
    PMSI_TUNNEL = 22,
    TUNNEL_ENCAPSULATION = 23,
    TRAFFIC_ENGINEERING = 24,
    IPV6_ADDRESS_SPECIFIC_EXTENDED_COMMUNITIES = 25,
    AIGP = 26,
    PE_DISTINGUISHER_LABELS = 27,
    BGP_LS_ATTRIBUTE = 29,
    LARGE_COMMUNITIES = 32,
    BGPSEC_PATH = 33,
    ONLY_TO_CUSTOMER = 35,
    BGP_DOMAIN_PATH = 36,
    SFP_ATTRIBUTE = 37,
    BFD_DISCRIMINATOR = 38,
    /// Next Hop-Dependent Characteristics - RFC 10093
    NEXT_HOP_DEPENDENT_CHARACTERISTIC = 39,
    BGP_PREFIX_SID = 40,
    BIER = 41,
    ATTR_SET = 128,
    /// <https://datatracker.ietf.org/doc/html/rfc2042>
    DEVELOPMENT = 255,

    /// Catch all for any unknown attribute types
    #[num_enum(catch_all)]
    // We have to explicitly assign this variant a number, otherwise the compiler will attempt to
    // assign it to 256 (previous + 1) and overflow the type.
    Unknown(u8) = 254,
}

impl PartialOrd for AttrType {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for AttrType {
    fn cmp(&self, other: &Self) -> Ordering {
        u8::from(*self).cmp(&u8::from(*other))
    }
}

pub fn get_deprecated_attr_type(attr_type: u8) -> Option<&'static str> {
    match attr_type {
        11 => Some("DPA"),
        12 => Some("ADVERTISER"),
        13 => Some("RCID_PATH"),
        19 => Some("SAFI Specific Attribute"),
        20 => Some("Connector Attribute"),
        21 => Some("AS_PATHLIMIT"),
        28 => Some("BGP Entropy Label Capability"),
        30 | 31 | 129 | 241 | 242 | 243 => Some("RFC8093"),

        _ => None,
    }
}

/// Convenience wrapper for a list of attributes
#[derive(PartialEq, Clone, Default, Eq)]
pub struct Attributes {
    // Black box type to allow for later changes/optimizations. The most common attributes could be
    // added as fields to allow for easier lookup.
    pub(crate) inner: Vec<Attribute>,
    /// RFC 7606 validation warnings collected during parsing
    pub(crate) validation_warnings: Vec<BgpValidationWarning>,
    /// Bitmask of seen attributes to allow O(1) checks. Fits in 4 u64s.
    pub(crate) attr_mask: [u64; 4],
}

/// Pick the effective AGGREGATOR value from the two attributes that can carry it.
///
/// AGGREGATOR holds a 2-octet ASN, so a 4-octet AS is sent as AS_TRANS there with the real value
/// in AS4_AGGREGATOR (RFC 6793 §4.2.3). Any other AGGREGATOR value is already the real one.
/// Attribute order must not change the answer, which is why both element paths and
/// [`Attributes::aggregator`] go through this function.
pub(crate) fn select_aggregator(
    aggregator: Option<(Asn, BgpIdentifier)>,
    as4_aggregator: Option<(Asn, BgpIdentifier)>,
) -> Option<(Asn, BgpIdentifier)> {
    const AS_TRANS: u32 = 23456;
    match aggregator {
        Some((asn, _)) if asn.to_u32() == AS_TRANS => as4_aggregator.or(aggregator),
        Some(value) => Some(value),
        None => as4_aggregator,
    }
}

impl std::fmt::Debug for Attributes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Attributes")
            .field("inner", &self.inner)
            .field("validation_warnings", &self.validation_warnings)
            .finish()
    }
}

impl Attributes {
    pub fn has_attr(&self, ty: AttrType) -> bool {
        let attr = u8::from(ty);
        (self.attr_mask[(attr / 64) as usize] & (1u64 << (attr % 64))) != 0
    }

    pub fn get_attr(&self, ty: AttrType) -> Option<Attribute> {
        self.inner
            .iter()
            .find(|x| x.value.attr_type() == ty)
            .cloned()
    }

    pub fn add_attr(&mut self, attr: Attribute) {
        let ty = attr.value.attr_code();
        self.attr_mask[(ty / 64) as usize] |= 1u64 << (ty % 64);
        self.inner.push(attr);
    }

    /// Check for missing well-known mandatory attributes.
    ///
    /// RFC 4271 (BGP-4) and RFC 4760 (MP-BGP) define which attributes are mandatory.
    /// - Pure Withdrawals: NO path attributes are required.
    /// - Announcements: ORIGIN and AS_PATH are strictly required.
    /// - NEXT_HOP is required if standard IPv4 NLRI is present or if no MP_REACH_NLRI is present.
    pub fn check_mandatory_attributes(&mut self, is_announcement: bool, has_standard_nlri: bool) {
        if !is_announcement {
            return;
        }

        // ORIGIN and AS_PATH are universally mandatory for all announcements.
        // RFC 8205 §5.2: for BGPsec UPDATE messages the RFC 4271 §6.3 checks on
        // the AS_PATH attribute do not apply, and BGPSEC_PATH takes the place of
        // AS_PATH, so a BGPSEC_PATH-bearing announcement does not require AS_PATH.
        if !self.has_attr(AttrType::ORIGIN) {
            self.validation_warnings
                .push(BgpValidationWarning::MissingWellKnownAttribute {
                    attr_type: AttrType::ORIGIN,
                });
        }
        if !self.has_attr(AttrType::AS_PATH) && !self.has_attr(AttrType::BGPSEC_PATH) {
            self.validation_warnings
                .push(BgpValidationWarning::MissingWellKnownAttribute {
                    attr_type: AttrType::AS_PATH,
                });
        }

        // NEXT_HOP is required if this is an IPv4 announcement (has standard NLRI)
        // or if we haven't seen MP_REACH_NLRI,
        // which implies standard NLRI is expected, since is_announcement.
        let has_mp_reach = self.has_attr(AttrType::MP_REACHABLE_NLRI);
        if (has_standard_nlri || !has_mp_reach) && !self.has_attr(AttrType::NEXT_HOP) {
            self.validation_warnings
                .push(BgpValidationWarning::MissingWellKnownAttribute {
                    attr_type: AttrType::NEXT_HOP,
                });
        }
    }

    /// RFC 10039 §4 does not allow D-PATH on classic IPv4 unicast NLRI, which an UPDATE can
    /// carry next to an IPVPN/EVPN MP_REACH_NLRI announcement. The UPDATE parser calls this
    /// once the NLRI fields are parsed, because the attribute-level check cannot see them.
    #[cfg(feature = "parser")]
    pub(crate) fn check_domain_path_with_classic_nlri(&mut self, has_classic_nlri: bool) {
        if !has_classic_nlri || !self.has_attr(AttrType::BGP_DOMAIN_PATH) {
            return;
        }

        let has_domain_path = self
            .inner
            .iter()
            .any(|attribute| matches!(attribute.value, AttributeValue::DomainPath(_)));
        let already_reported = self.validation_warnings.iter().any(|warning| {
            matches!(
                warning,
                BgpValidationWarning::OptionalAttributeError { attr_type, .. }
                    if *attr_type == AttrType::BGP_DOMAIN_PATH
            )
        });
        if !has_domain_path || already_reported {
            return;
        }

        self.add_validation_warning(BgpValidationWarning::OptionalAttributeError {
            attr_type: AttrType::BGP_DOMAIN_PATH,
            reason: "D-PATH is only valid on IPVPN or EVPN routes, this UPDATE also carries classic IPv4 unicast NLRI (AFI 1, SAFI 1): RFC 10039 §4 requires treat-as-withdraw".to_string(),
        });
    }

    /// RFC 4760 §3: an UPDATE that carries no NLRI other than the one encoded in
    /// MP_REACH_NLRI SHOULD NOT carry the NEXT_HOP attribute; a receiver SHOULD
    /// ignore the attribute if present. The UPDATE parser calls this once the
    /// NLRI fields are known, since the attribute-level check cannot see them.
    #[cfg(feature = "parser")]
    pub(crate) fn check_next_hop_with_only_mp_reach(&mut self, has_only_mp_reach_nlri: bool) {
        if !has_only_mp_reach_nlri {
            return;
        }
        if self.has_attr(AttrType::NEXT_HOP) {
            self.add_validation_warning(BgpValidationWarning::NextHopWithOnlyMpReach);
        }
    }

    /// RFC 4271bis §7.1.1: an UPDATE carrying MP_REACH_NLRI MUST NOT carry
    /// NEXT_HOP even when classic IPv4 NLRI is also present. The RFC 4760
    /// MP_REACH-only case keeps its dedicated finding.
    #[cfg(feature = "parser")]
    pub(crate) fn check_next_hop_with_mp_reach(
        &mut self,
        has_mp_reach: bool,
        has_standard_nlri: bool,
    ) {
        if has_mp_reach && has_standard_nlri && self.has_attr(AttrType::NEXT_HOP) {
            self.add_validation_warning(BgpValidationWarning::NextHopWithMpReach);
        }
    }

    /// RFC 4271bis §13.3.3: NEXT_HOP MUST NOT be included unless the legacy
    /// IPv4 encoding is in use (classic NLRI present). An UPDATE with no
    /// classic NLRI and no MP_REACH_NLRI (for example a withdrawal-only
    /// UPDATE) has no use for NEXT_HOP.
    #[cfg(feature = "parser")]
    pub(crate) fn check_next_hop_without_legacy_nlri(
        &mut self,
        has_mp_reach: bool,
        has_standard_nlri: bool,
    ) {
        if !has_mp_reach && !has_standard_nlri && self.has_attr(AttrType::NEXT_HOP) {
            self.add_validation_warning(BgpValidationWarning::NextHopWithoutLegacyNlri);
        }
    }

    /// RFC 8205 §3, §4.1, §5.2: single-message checks on an UPDATE carrying
    /// BGPSEC_PATH.
    ///
    /// A BGPsec UPDATE replaces AS_PATH with BGPSEC_PATH, must not carry both
    /// attributes, must encode its prefix in MP_REACH_NLRI rather than classic
    /// NLRI, and must advertise only one prefix. Peer AS, confederation,
    /// pCount=0 and signature verification need session or RPKI context that
    /// MRT messages do not carry, so they stay out of the parser.
    #[cfg(feature = "parser")]
    pub(crate) fn check_bgpsec_path_update(
        &mut self,
        announced_prefixes: &[NetworkPrefix],
        has_standard_nlri: bool,
    ) {
        if !self.has_attr(AttrType::BGPSEC_PATH) {
            return;
        }

        if self.has_attr(AttrType::AS_PATH) {
            self.add_validation_warning(BgpValidationWarning::BgpsecPathWithAsPath);
        }

        if has_standard_nlri || !self.has_attr(AttrType::MP_REACHABLE_NLRI) {
            // RFC 8205 §4.1: the advertised prefix must be carried in
            // MP_REACH_NLRI; classic NLRI, or no MP_REACH_NLRI at all, is
            // outside the BGPsec encoding.
            self.add_validation_warning(BgpValidationWarning::BgpsecPrefixNotInMpReach);
        }

        let mut prefix_count = announced_prefixes.len();
        for attribute in &self.inner {
            if let AttributeValue::MpReachNlri(nlri) = &attribute.value {
                prefix_count += nlri.prefixes.len();
                prefix_count += nlri.labeled_prefixes.as_ref().map_or(0, Vec::len);
                prefix_count += nlri.link_state_nlris.as_ref().map_or(0, Vec::len);
                prefix_count += nlri.flowspec_nlris.as_ref().map_or(0, Vec::len);
                prefix_count += nlri.evpn_nlris.as_ref().map_or(0, Vec::len);
                prefix_count += nlri.ct_nlris.as_ref().map_or(0, Vec::len);
            }
        }
        if prefix_count != 1 {
            self.add_validation_warning(BgpValidationWarning::BgpsecUpdateMultiplePrefixes {
                prefix_count,
            });
        }
    }

    /// Add a validation warning to the attributes
    pub fn add_validation_warning(&mut self, warning: BgpValidationWarning) {
        self.validation_warnings.push(warning);
    }

    /// Get all validation warnings for these attributes
    pub fn validation_warnings(&self) -> &[BgpValidationWarning] {
        &self.validation_warnings
    }

    /// Strongest conformant receiver action across all validation warnings on
    /// these attributes (RFC 7606 §3(h)).
    ///
    /// RFC 7606 §3(h): "When multiple attribute errors exist in an UPDATE
    /// message, if the same approach (as described in Section 2) is specified
    /// for the handling of these malformed attributes, then the specified
    /// approach MUST be used. Otherwise, the approach with the strongest
    /// action MUST be used."
    ///
    /// [`ValidationAction`] is ordered from most severe to least severe, so
    /// the strongest action is the minimum across each warning's
    /// [`action()`](BgpValidationWarning::action). Returns
    /// [`ValidationAction::None`] when there are no warnings.
    pub fn aggregate_validation_action(&self) -> ValidationAction {
        self.validation_warnings
            .iter()
            .map(BgpValidationWarning::action)
            .min()
            .unwrap_or(ValidationAction::None)
    }

    /// Check if there are any validation warnings
    pub fn has_validation_warnings(&self) -> bool {
        !self.validation_warnings.is_empty()
    }

    /// Get the `ORIGIN` attribute. In the event that this attribute is not present,
    /// [Origin::INCOMPLETE] will be returned instead.
    pub fn origin(&self) -> Origin {
        self.inner
            .iter()
            .find_map(|x| match &x.value {
                AttributeValue::Origin(x) => Some(*x),
                _ => None,
            })
            .unwrap_or(Origin::INCOMPLETE)
    }

    /// Get the `ORIGINATOR_ID` attribute if present.
    pub fn origin_id(&self) -> Option<BgpIdentifier> {
        self.inner.iter().find_map(|x| match &x.value {
            AttributeValue::OriginatorId(x) => Some(*x),
            _ => None,
        })
    }

    /// Get the `NEXT_HOP` attribute if present.
    ///
    /// **Note**: Even when this attribute is not present, the next hop address may still be
    /// attainable from the `MP_REACH_NLRI` attribute.
    pub fn next_hop(&self) -> Option<IpAddr> {
        self.inner.iter().find_map(|x| match &x.value {
            AttributeValue::NextHop(x) => Some(*x),
            _ => None,
        })
    }

    pub fn multi_exit_discriminator(&self) -> Option<u32> {
        self.inner.iter().find_map(|x| match &x.value {
            AttributeValue::MultiExitDiscriminator(x) => Some(*x),
            _ => None,
        })
    }

    pub fn local_preference(&self) -> Option<u32> {
        self.inner.iter().find_map(|x| match &x.value {
            AttributeValue::LocalPreference(x) => Some(*x),
            _ => None,
        })
    }

    pub fn only_to_customer(&self) -> Option<Asn> {
        self.inner.iter().find_map(|x| match &x.value {
            AttributeValue::OnlyToCustomer(x) => Some(*x),
            _ => None,
        })
    }

    pub fn atomic_aggregate(&self) -> bool {
        self.inner
            .iter()
            .any(|x| matches!(&x.value, AttributeValue::AtomicAggregate))
    }

    pub fn aggregator(&self) -> Option<(Asn, BgpIdentifier)> {
        // AGGREGATOR carries a 2-octet ASN, so a 4-octet aggregating AS is sent as AS_TRANS there
        // with the real value in AS4_AGGREGATOR (RFC 6793 §4.2.3). Any other AGGREGATOR value is
        // the real one, whatever order the two attributes arrive in.
        let mut aggregator = None;
        let mut as4_aggregator = None;
        for attribute in &self.inner {
            match &attribute.value {
                AttributeValue::Aggregator { asn, id } => {
                    aggregator.get_or_insert((*asn, *id));
                }
                AttributeValue::As4Aggregator { asn, id } => {
                    as4_aggregator.get_or_insert((*asn, *id));
                }
                _ => {}
            }
        }
        select_aggregator(aggregator, as4_aggregator)
    }

    pub fn clusters(&self) -> Option<&[u32]> {
        self.inner.iter().find_map(|x| match &x.value {
            AttributeValue::Clusters(x) => Some(x.as_ref()),
            _ => None,
        })
    }

    // These implementations are horribly inefficient, but they were super easy to write and use

    /// Get the AS_PATH (type 2) attribute value, without merging a
    /// coexisting AS4_PATH. See [`Attributes::effective_as_path`] for the
    /// RFC 6793 merged path.
    pub fn as_path(&self) -> Option<&AsPath> {
        self.inner.iter().find_map(|x| match &x.value {
            AttributeValue::AsPath(path) => Some(path),
            _ => None,
        })
    }

    /// Get the AS4_PATH (type 17) attribute value if present.
    pub fn as4_path(&self) -> Option<&AsPath> {
        self.inner.iter().find_map(|x| match &x.value {
            AttributeValue::As4Path(path) => Some(path),
            _ => None,
        })
    }

    /// Get the effective AS path per RFC 6793 §4.2.3.
    ///
    /// When both AS_PATH and AS4_PATH are present (a 2-octet session carrying
    /// 4-octet AS numbers), the two are merged: the leading ASes come from the
    /// 2-octet AS_PATH and the trailing ASes from the 4-octet AS4_PATH.
    /// However, when an AGGREGATOR attribute is present with an AS number
    /// other than AS_TRANS, §4.2.3 requires AS4_AGGREGATOR and AS4_PATH to be
    /// ignored and AS_PATH taken as the AS path information.
    /// Otherwise whichever attribute is present is returned as-is.
    pub fn effective_as_path(&self) -> Option<AsPath> {
        let mut aggregator_asn = None;
        let mut as4_aggregator_present = false;
        for attribute in &self.inner {
            match &attribute.value {
                AttributeValue::Aggregator { asn, .. } => {
                    aggregator_asn.get_or_insert(*asn);
                }
                AttributeValue::As4Aggregator { .. } => as4_aggregator_present = true,
                _ => {}
            }
        }
        AsPath::resolve_effective_path(
            self.as_path(),
            self.as4_path(),
            aggregator_asn,
            as4_aggregator_present,
        )
    }

    pub fn get_reachable_nlri(&self) -> Option<&Nlri> {
        self.inner.iter().find_map(|x| match &x.value {
            AttributeValue::MpReachNlri(x) => Some(x),
            _ => None,
        })
    }

    pub fn get_unreachable_nlri(&self) -> Option<&Nlri> {
        self.inner.iter().find_map(|x| match &x.value {
            AttributeValue::MpUnreachNlri(x) => Some(x),
            _ => None,
        })
    }

    /// Extended communities carried by the EXTENDED_COMMUNITIES attribute, if present.
    pub fn extended_communities(&self) -> Option<&[ExtendedCommunity]> {
        self.inner.iter().find_map(|x| match &x.value {
            AttributeValue::ExtendedCommunities(x) => Some(x.as_slice()),
            _ => None,
        })
    }

    /// Color value from the first Color extended community (RFC 9012 §4.5), if any.
    ///
    /// On a Flow-Spec redirect-to-IP route the Color extended community acts as
    /// the Mapping Community (RFC 9832 §5.1, §7.11).
    pub fn color(&self) -> Option<u32> {
        self.extended_communities()?
            .iter()
            .find_map(|community| match community {
                ExtendedCommunity::Color(color) => Some(color.color),
                _ => None,
            })
    }

    /// Effective Transport Class ID carried by RFC 9832 Transport Class Route
    /// Target extended communities on this route.
    ///
    /// RFC 9832 §7.14: when both a transitive (type 0x0a) and a non-transitive
    /// (type 0x4a) Transport Class extended community are present, only the
    /// transitive one is used. The first transitive one wins; a non-transitive
    /// one is used only when no transitive one is present.
    pub fn effective_transport_class_id(&self) -> Option<u32> {
        let mut non_transitive = None;
        for community in self.extended_communities()?.iter() {
            if let ExtendedCommunity::TransportClassRouteTarget(tc) = community {
                if tc.transitive {
                    return Some(tc.tc_id);
                }
                if non_transitive.is_none() {
                    non_transitive = Some(tc.tc_id);
                }
            }
        }
        non_transitive
    }

    pub fn iter_communities(&self) -> MetaCommunitiesIter<'_> {
        MetaCommunitiesIter {
            attributes: &self.inner,
            index: 0,
        }
    }

    /// Get an iterator over the held [AttributeValue]s. If you also need attribute flags, consider
    /// using [Attributes::into_attributes_iter] instead.
    pub fn iter(&self) -> <&'_ Self as IntoIterator>::IntoIter {
        self.into_iter()
    }

    /// Get an iterator over the held [Attribute]s. If you do no not need attribute flags, consider
    /// using [Attributes::iter] instead.
    pub fn into_attributes_iter(self) -> impl Iterator<Item = Attribute> {
        self.inner.into_iter()
    }
}

pub struct MetaCommunitiesIter<'a> {
    attributes: &'a [Attribute],
    index: usize,
}

impl Iterator for MetaCommunitiesIter<'_> {
    type Item = MetaCommunity;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match &self.attributes.first()?.value {
                AttributeValue::Communities(x) if self.index < x.len() => {
                    self.index += 1;
                    return Some(MetaCommunity::Plain(x[self.index - 1]));
                }
                AttributeValue::ExtendedCommunities(x) if self.index < x.len() => {
                    self.index += 1;
                    return Some(MetaCommunity::Extended(x[self.index - 1]));
                }
                AttributeValue::LargeCommunities(x) if self.index < x.len() => {
                    self.index += 1;
                    return Some(MetaCommunity::Large(x[self.index - 1]));
                }
                AttributeValue::Ipv6AddressSpecificExtendedCommunities(x)
                    if self.index < x.len() =>
                {
                    self.index += 1;
                    return Some(MetaCommunity::Ipv6Extended(x[self.index - 1]));
                }
                _ => {
                    self.attributes = &self.attributes[1..];
                    self.index = 0;
                }
            }
        }
    }
}

fn compute_mask(inner: &[Attribute]) -> [u64; 4] {
    let mut attr_mask = [0; 4];
    for attr in inner {
        let ty = attr.value.attr_code();
        attr_mask[(ty / 64) as usize] |= 1u64 << (ty % 64);
    }
    attr_mask
}

impl FromIterator<Attribute> for Attributes {
    fn from_iter<T: IntoIterator<Item = Attribute>>(iter: T) -> Self {
        let inner: Vec<Attribute> = iter.into_iter().collect();
        let attr_mask = compute_mask(&inner);
        Attributes {
            inner,
            validation_warnings: Vec::new(),
            attr_mask,
        }
    }
}

impl From<Vec<Attribute>> for Attributes {
    fn from(value: Vec<Attribute>) -> Self {
        let attr_mask = compute_mask(&value);
        Attributes {
            inner: value,
            validation_warnings: Vec::new(),
            attr_mask,
        }
    }
}

impl Extend<Attribute> for Attributes {
    fn extend<T: IntoIterator<Item = Attribute>>(&mut self, iter: T) {
        for attr in iter {
            self.add_attr(attr);
        }
    }
}

impl Extend<AttributeValue> for Attributes {
    fn extend<T: IntoIterator<Item = AttributeValue>>(&mut self, iter: T) {
        self.extend(iter.into_iter().map(Attribute::from))
    }
}

impl FromIterator<AttributeValue> for Attributes {
    fn from_iter<T: IntoIterator<Item = AttributeValue>>(iter: T) -> Self {
        let inner: Vec<Attribute> = iter.into_iter().map(Attribute::from).collect();
        let attr_mask = compute_mask(&inner);
        Attributes {
            inner,
            validation_warnings: Vec::new(),
            attr_mask,
        }
    }
}

impl IntoIterator for Attributes {
    type Item = AttributeValue;
    type IntoIter = Map<IntoIter<Attribute>, fn(Attribute) -> AttributeValue>;

    fn into_iter(self) -> Self::IntoIter {
        self.inner.into_iter().map(|x| x.value)
    }
}

impl<'a> IntoIterator for &'a Attributes {
    type Item = &'a AttributeValue;
    type IntoIter = Map<Iter<'a, Attribute>, fn(&Attribute) -> &AttributeValue>;

    fn into_iter(self) -> Self::IntoIter {
        self.inner.iter().map(|x| &x.value)
    }
}

#[cfg(feature = "serde")]
mod serde_impl {
    use super::*;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    impl Serialize for Attributes {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            self.inner.serialize(serializer)
        }
    }

    impl<'de> Deserialize<'de> for Attributes {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: Deserializer<'de>,
        {
            let inner = <Vec<Attribute>>::deserialize(deserializer)?;
            let attr_mask = compute_mask(&inner);
            Ok(Attributes {
                inner,
                validation_warnings: Vec::new(),
                attr_mask,
            })
        }
    }
}

/// BGP Attribute struct with attribute value and flag
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
pub struct Attribute {
    pub value: AttributeValue,
    /// Bitflags serialize as a string like `"OPTIONAL | TRANSITIVE"`.
    #[cfg_attr(feature = "ts-rs", ts(type = "string"))]
    pub flag: AttrFlags,
}

impl Attribute {
    pub const fn is_optional(&self) -> bool {
        self.flag.contains(AttrFlags::OPTIONAL)
    }

    pub const fn is_transitive(&self) -> bool {
        self.flag.contains(AttrFlags::TRANSITIVE)
    }

    pub const fn is_partial(&self) -> bool {
        self.flag.contains(AttrFlags::PARTIAL)
    }

    pub const fn is_extended(&self) -> bool {
        self.flag.contains(AttrFlags::EXTENDED)
    }
}

impl From<AttributeValue> for Attribute {
    fn from(value: AttributeValue) -> Self {
        Attribute {
            flag: value.default_flags(),
            value,
        }
    }
}

/// AIGP TLV (Type-Length-Value) entry - RFC 7311
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AigpTlv {
    pub tlv_type: u8,
    pub length: u16,
    pub value: Bytes,
}

/// AIGP (Accumulated IGP Metric) Attribute - RFC 7311
///
/// Type 26, optional non-transitive attribute containing TLVs.
/// The AIGP TLV (Type=1) contains an 8-octet accumulated metric value.
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Aigp {
    pub tlvs: Vec<AigpTlv>,
}

impl Aigp {
    /// Get the accumulated metric from the first AIGP TLV (Type=1)
    pub fn accumulated_metric(&self) -> Option<u64> {
        self.tlvs
            .iter()
            .find(|tlv| tlv.tlv_type == 1)
            .and_then(|tlv| {
                if tlv.value.len() >= 8 {
                    Some(u64::from_be_bytes([
                        tlv.value[0],
                        tlv.value[1],
                        tlv.value[2],
                        tlv.value[3],
                        tlv.value[4],
                        tlv.value[5],
                        tlv.value[6],
                        tlv.value[7],
                    ]))
                } else {
                    None
                }
            })
    }
}

/// Raw TLV with 1-octet type and 1-octet value length.
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RawTlv8 {
    pub tlv_type: u8,
    pub value: Bytes,
}

/// Raw TLV with 1-octet type and 2-octet value length.
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RawTlv8Ext {
    pub tlv_type: u8,
    pub value: Bytes,
}

/// Raw TLV with 2-octet type and 2-octet value length.
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RawTlv16 {
    pub tlv_type: u16,
    pub value: Bytes,
}

/// BFD Discriminator Attribute - RFC 9026
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BfdDiscriminatorAttribute {
    pub mode: u8,
    pub discriminator: u32,
    pub tlvs: Vec<RawTlv8>,
}

/// BGP Prefix-SID Attribute - RFC 8669
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BgpPrefixSidAttribute {
    pub tlvs: Vec<RawTlv8Ext>,
}

/// BIER Attribute - RFC 9793
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BierAttribute {
    pub tlvs: Vec<RawTlv16>,
}

/// SFP Attribute - RFC 9015
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SfpAttribute {
    pub tlvs: Vec<RawTlv8Ext>,
}

/// Next Hop-Dependent Characteristics (NHC) Attribute - RFC 10093
///
/// Optional transitive attribute (type code 39) carrying characteristics of
/// the next hop that apply to the routes advertised in the same UPDATE. The
/// header's AFI, SAFI and next hop bytes are kept as carried: RFC 4760 §3
/// defines those fields and the next hop length varies with the family.
///
/// Characteristics this crate does not decode stay in
/// [`NhcCharacteristic::Unknown`] with their bytes. Malformed values are
/// retained raw through the shared RFC 7606 path, with the attribute-discard
/// disposition of RFC 10093 §2.4. A decoded NHC is no longer reported in
/// `BgpElem::unknown`; read it from the record attributes.
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct NhcAttribute {
    /// Address Family Identifier from the NHC header.
    pub afi: u16,
    /// Subsequent Address Family Identifier from the NHC header.
    pub safi: u8,
    /// Network address of the next hop, exactly as carried (length is implied by `len()`).
    pub next_hop: Vec<u8>,
    /// Characteristic TLVs in wire order.
    pub characteristics: Vec<NhcCharacteristic>,
}

/// One Characteristic TLV of a Next Hop-Dependent Characteristics attribute - RFC 10093
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum NhcCharacteristic {
    /// BGP Identifier characteristic (code 3, RFC 10093 §3).
    ///
    /// A malformed BGPID TLV (length other than 8 octets, or a zero BGP
    /// Identifier) is dropped with a validation warning; a duplicate BGPID is
    /// disregarded after the first (RFC 10093 §3.4), so it is not retained in
    /// [`NhcCharacteristic::Unknown`].
    BgpId {
        /// 4-octet BGP Identifier.
        bgp_identifier: BgpIdentifier,
        /// 4-octet AS Number of the speaker that owns the BGP Identifier.
        asn: Asn,
    },
    /// Any characteristic this crate does not decode, with code and value bytes kept.
    Unknown {
        /// Characteristic Code from the TLV header.
        code: u16,
        /// Characteristic Value bytes, exactly as carried.
        value: Vec<u8>,
    },
}

impl NhcAttribute {
    /// The first BGP Identifier characteristic (code 3), if any.
    ///
    /// RFC 10093 §3.4 says receivers disregard any BGPID TLV after the first,
    /// and a BGPID whose identifier is zero is malformed and disregarded too.
    pub fn bgp_id(&self) -> Option<(BgpIdentifier, Asn)> {
        self.characteristics
            .iter()
            .find_map(|characteristic| match characteristic {
                NhcCharacteristic::BgpId {
                    bgp_identifier,
                    asn,
                } if !bgp_identifier.is_unspecified() => Some((*bgp_identifier, *asn)),
                NhcCharacteristic::BgpId { .. } | NhcCharacteristic::Unknown { .. } => None,
            })
    }
}

/// BGP Domain Path (D-PATH) Attribute - RFC 10039
///
/// Optional transitive attribute listing the sequence of domains through
/// which an EVPN/IPVPN inter-subnet forwarding route has passed.
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DomainPathAttribute {
    pub segments: Vec<DomainPathSegment>,
}

/// One domain segment of a BGP Domain Path (D-PATH) attribute - RFC 10039
///
/// RFC 10039 §4 requires every segment to contain at least one domain.
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DomainPathSegment {
    pub domains: Vec<DomainPathDomain>,
}

/// One domain of a BGP Domain Path (D-PATH) attribute - RFC 10039
///
/// The Global/Local Administrator pair forms the 6-octet DOMAIN-ID; RFC 10039
/// §4 recommends reporting both parts as opaque unsigned integers.
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DomainPathDomain {
    /// 4-octet Global Administrator (opaque; MAY carry an ASN or IPv4 address).
    pub global_admin: u32,
    /// 2-octet Local Administrator (opaque).
    pub local_admin: u16,
    /// 1-octet ISF_SAFI_TYPE (0 = gateway PE local ISF route, 70 = EVPN, 128 = IPVPN).
    pub isf_safi_type: u8,
}

/// BGPsec_PATH attribute - RFC 8205 §3
///
/// Optional non-transitive attribute (type code 33) carrying the secured path
/// of a BGPsec UPDATE. The Secure_Path is a sequence of 6-octet segments and
/// is followed by one or two Signature_Blocks. Opaque fields (SKI and
/// signature bytes) are kept verbatim so the attribute re-encodes
/// byte-for-byte.
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BgpsecPathAttribute {
    /// Secure_Path segments in wire order (RFC 8205 §3.1).
    pub secure_path: Vec<BgpsecSecurePathSegment>,
    /// Signature_Blocks in wire order (RFC 8205 §3.2); one or two blocks.
    pub signature_blocks: Vec<BgpsecSignatureBlock>,
}

/// One 6-octet Secure_Path Segment - RFC 8205 §3.1
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BgpsecSecurePathSegment {
    /// pCount: number of repetitions of the AS number the signature covers.
    pub p_count: u8,
    /// Raw Flags octet: the most significant bit is Confed_Segment, the
    /// remaining 7 bits are unassigned.
    pub flags: u8,
    /// 4-octet AS Number of the speaker that added this segment.
    pub asn: Asn,
}

impl BgpsecSecurePathSegment {
    /// Whether the Confed_Segment flag (most significant Flags bit) is set.
    pub const fn confed_segment(&self) -> bool {
        self.flags & 0x80 != 0
    }

    /// The 7 unassigned Flags bits, preserved exactly as carried.
    pub const fn unassigned_flags(&self) -> u8 {
        self.flags & 0x7f
    }
}

/// One Signature_Block - RFC 8205 §3.2
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BgpsecSignatureBlock {
    /// Algorithm Suite Identifier (RFC 8208).
    pub algorithm_suite: u8,
    /// Signature Segments in wire order, one per Secure_Path Segment.
    pub signatures: Vec<BgpsecSignatureSegment>,
}

/// One Signature Segment - RFC 8205 §3.2
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BgpsecSignatureSegment {
    /// 20-octet Subject Key Identifier.
    pub ski: [u8; 20],
    /// Signature bytes, exactly as carried.
    pub signature: Bytes,
}

/// BGP Traffic Engineering Attribute - RFC 5543
#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TrafficEngineering {
    /// Switching Capability code defined by GMPLS.
    pub switching_capability: u8,

    /// Interface encoding code defined by GMPLS.
    pub encoding: u8,

    /// Reserved wire value.
    ///
    /// RFC 5543 says originators should set this to zero and receivers
    /// must ignore it.
    pub reserved: u16,

    /// Maximum LSP bandwidth for priorities 0 through 7, in bytes per second.
    pub max_lsp_bandwidth: [f32; 8],

    /// Switching-capability-specific information retained as raw bytes.
    pub switching_capability_specific: Bytes,
}

impl PartialEq for TrafficEngineering {
    fn eq(&self, other: &Self) -> bool {
        self.switching_capability == other.switching_capability
            && self.encoding == other.encoding
            && self.reserved == other.reserved
            && self
                .max_lsp_bandwidth
                .iter()
                .zip(other.max_lsp_bandwidth.iter())
                .all(|(left, right)| left.to_bits() == right.to_bits())
            && self.switching_capability_specific == other.switching_capability_specific
    }
}

impl Eq for TrafficEngineering {}

/// ATTR_SET Attribute - RFC 6368
///
/// Used in BGP/MPLS IP VPNs to transparently carry customer BGP path attributes
/// through the VPN core. Acts as a stack where attributes are "pushed" at the
/// PE ingress and "popped" at the PE egress.
///
/// Type 128, optional transitive attribute.
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AttrSet {
    /// Origin AS number (customer network AS)
    pub origin_as: Asn,
    /// Nested path attributes
    pub attributes: Attributes,
}

/// The `AttributeValue` enum represents different kinds of Attribute values.
///
/// Serde (and therefore the WASM JSON output) uses default external tagging:
/// data-carrying variants serialize as `{ "<VariantName>": payload }`, while
/// unit variants (e.g. `AtomicAggregate`) serialize as the bare string
/// `"<VariantName>"`.
///
/// Long-tail variants (`LinkState`, `TunnelEncapsulation`, ...) are typed as
/// opaque `Record<string, unknown>` in the generated TypeScript; the common
/// variants are fully typed. `AsPath`/`As4Path` payloads have a custom serde
/// encoding (flat array of ASNs, nested arrays for AS_SETs), inlined here.
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
pub enum AttributeValue {
    Origin(Origin),
    /// AS_PATH (type 2), RFC 4271 §4.3.
    ///
    /// On encode, the segment width follows the session's `asn_len` passed to
    /// [`Attribute::encode_to`]: a 4-octet session encodes 4-octet AS
    /// numbers directly. This is the variant to use when building announcements.
    #[cfg_attr(feature = "ts-rs", ts(as = "AsPathWire"))]
    AsPath(AsPath),
    /// AS4_PATH (type 17), RFC 6793 §4.2 — the migration fallback that carries
    /// the full path with 4-octet AS numbers alongside a 2-octet AS_PATH.
    ///
    /// Segments always encode as 4-octet regardless of the session's `asn_len`.
    /// Only speakers sending 4-octet AS numbers over a 2-octet session should
    /// emit this attribute; RFC 6793 §4.1 forbids it on 4-octet sessions.
    #[cfg_attr(feature = "ts-rs", ts(as = "AsPathWire"))]
    As4Path(AsPath),
    NextHop(IpAddr),
    MultiExitDiscriminator(u32),
    LocalPreference(u32),
    OnlyToCustomer(Asn),
    AtomicAggregate,
    /// AGGREGATOR (type 7), RFC 4271 §4.3.8.
    ///
    /// On encode, the AS number width follows the session's `asn_len`.
    Aggregator {
        asn: Asn,
        id: BgpIdentifier,
    },
    /// AS4_AGGREGATOR (type 18), RFC 6793 — carries the aggregator AS number
    /// as 4 octets alongside a 2-octet AGGREGATOR. Always encodes the AS
    /// number as 4 octets.
    As4Aggregator {
        asn: Asn,
        id: BgpIdentifier,
    },
    Communities(Vec<Community>),
    ExtendedCommunities(Vec<ExtendedCommunity>),
    Ipv6AddressSpecificExtendedCommunities(Vec<Ipv6AddrExtCommunity>),
    LargeCommunities(Vec<LargeCommunity>),
    OriginatorId(BgpIdentifier),
    Clusters(Vec<u32>),
    MpReachNlri(Nlri),
    MpUnreachNlri(Nlri),
    /// BGP Link-State attribute - RFC 7752
    #[cfg_attr(feature = "ts-rs", ts(type = "Record<string, unknown>"))]
    LinkState(crate::models::bgp::linkstate::LinkStateAttribute),
    /// BGP Tunnel Encapsulation attribute - RFC 9012
    #[cfg_attr(feature = "ts-rs", ts(type = "Record<string, unknown>"))]
    TunnelEncapsulation(crate::models::bgp::tunnel_encap::TunnelEncapAttribute),
    /// BGP Traffic Engineering attribute - RFC 5543
    #[cfg_attr(feature = "ts-rs", ts(type = "Record<string, unknown>"))]
    TrafficEngineering(TrafficEngineering),
    /// BFD Discriminator attribute - RFC 9026
    #[cfg_attr(feature = "ts-rs", ts(type = "Record<string, unknown>"))]
    BfdDiscriminator(BfdDiscriminatorAttribute),
    /// BGP Prefix-SID attribute - RFC 8669
    #[cfg_attr(feature = "ts-rs", ts(type = "Record<string, unknown>"))]
    BgpPrefixSid(BgpPrefixSidAttribute),
    /// BIER attribute - RFC 9793
    #[cfg_attr(feature = "ts-rs", ts(type = "Record<string, unknown>"))]
    Bier(BierAttribute),
    /// SFP attribute - RFC 9015
    #[cfg_attr(feature = "ts-rs", ts(type = "Record<string, unknown>"))]
    Sfp(SfpAttribute),
    /// BGP Domain Path (D-PATH) attribute - RFC 10039
    #[cfg_attr(feature = "ts-rs", ts(type = "Record<string, unknown>"))]
    DomainPath(DomainPathAttribute),
    /// BGPsec_PATH attribute - RFC 8205 §3
    #[cfg_attr(feature = "ts-rs", ts(type = "Record<string, unknown>"))]
    BgpsecPath(BgpsecPathAttribute),
    /// Next Hop-Dependent Characteristics (NHC) attribute - RFC 10093
    #[cfg_attr(feature = "ts-rs", ts(type = "Record<string, unknown>"))]
    Nhc(NhcAttribute),
    Development(Vec<u8>),
    Raw(AttrRaw),
    Deprecated(AttrRaw),
    Unknown(AttrRaw),
    /// AIGP (Accumulated IGP Metric) attribute - RFC 7311
    #[cfg_attr(feature = "ts-rs", ts(type = "Record<string, unknown>"))]
    Aigp(Aigp),
    /// ATTR_SET attribute - RFC 6368
    #[cfg_attr(feature = "ts-rs", ts(type = "Record<string, unknown>"))]
    AttrSet(AttrSet),
}

impl From<Origin> for AttributeValue {
    fn from(value: Origin) -> Self {
        AttributeValue::Origin(value)
    }
}

/// Converts to the AS_PATH (type 2) attribute value. Use [`AttributeValue::As4Path`]
/// explicitly to build the RFC 6793 migration-fallback attribute.
impl From<AsPath> for AttributeValue {
    fn from(path: AsPath) -> Self {
        AttributeValue::AsPath(path)
    }
}

/// Category of an attribute.
///
/// <https://datatracker.ietf.org/doc/html/rfc4271#section-5>
#[derive(Debug, PartialEq, Eq, Hash, Copy, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum AttributeCategory {
    WellKnownMandatory,
    WellKnownDiscretionary,
    OptionalTransitive,
    OptionalNonTransitive,
}

impl AttributeValue {
    pub fn attr_type(&self) -> AttrType {
        match self {
            AttributeValue::Origin(_) => AttrType::ORIGIN,
            AttributeValue::AsPath(_) => AttrType::AS_PATH,
            AttributeValue::As4Path(_) => AttrType::AS4_PATH,
            AttributeValue::NextHop(_) => AttrType::NEXT_HOP,
            AttributeValue::MultiExitDiscriminator(_) => AttrType::MULTI_EXIT_DISCRIMINATOR,
            AttributeValue::LocalPreference(_) => AttrType::LOCAL_PREFERENCE,
            AttributeValue::OnlyToCustomer(_) => AttrType::ONLY_TO_CUSTOMER,
            AttributeValue::AtomicAggregate => AttrType::ATOMIC_AGGREGATE,
            AttributeValue::Aggregator { .. } => AttrType::AGGREGATOR,
            AttributeValue::As4Aggregator { .. } => AttrType::AS4_AGGREGATOR,
            AttributeValue::Communities(_) => AttrType::COMMUNITIES,
            AttributeValue::ExtendedCommunities(_) => AttrType::EXTENDED_COMMUNITIES,
            AttributeValue::Ipv6AddressSpecificExtendedCommunities(_) => {
                AttrType::IPV6_ADDRESS_SPECIFIC_EXTENDED_COMMUNITIES
            }
            AttributeValue::LargeCommunities(_) => AttrType::LARGE_COMMUNITIES,
            AttributeValue::OriginatorId(_) => AttrType::ORIGINATOR_ID,
            AttributeValue::Clusters(_) => AttrType::CLUSTER_LIST,
            AttributeValue::MpReachNlri(_) => AttrType::MP_REACHABLE_NLRI,
            AttributeValue::MpUnreachNlri(_) => AttrType::MP_UNREACHABLE_NLRI,
            AttributeValue::LinkState(_) => AttrType::BGP_LS_ATTRIBUTE,
            AttributeValue::TunnelEncapsulation(_) => AttrType::TUNNEL_ENCAPSULATION,
            AttributeValue::TrafficEngineering(_) => AttrType::TRAFFIC_ENGINEERING,
            AttributeValue::BfdDiscriminator(_) => AttrType::BFD_DISCRIMINATOR,
            AttributeValue::BgpPrefixSid(_) => AttrType::BGP_PREFIX_SID,
            AttributeValue::Bier(_) => AttrType::BIER,
            AttributeValue::Sfp(_) => AttrType::SFP_ATTRIBUTE,
            AttributeValue::DomainPath(_) => AttrType::BGP_DOMAIN_PATH,
            AttributeValue::BgpsecPath(_) => AttrType::BGPSEC_PATH,
            AttributeValue::Nhc(_) => AttrType::NEXT_HOP_DEPENDENT_CHARACTERISTIC,
            AttributeValue::Development(_) => AttrType::DEVELOPMENT,
            AttributeValue::Raw(x) | AttributeValue::Deprecated(x) | AttributeValue::Unknown(x) => {
                x.attr_type()
            }
            AttributeValue::Aigp(_) => AttrType::AIGP,
            AttributeValue::AttrSet(_) => AttrType::ATTR_SET,
        }
    }

    pub fn attr_code(&self) -> u8 {
        match self {
            AttributeValue::Raw(x) | AttributeValue::Deprecated(x) | AttributeValue::Unknown(x) => {
                x.code
            }
            _ => self.attr_type().into(),
        }
    }

    pub fn attr_category(&self) -> Option<AttributeCategory> {
        use AttributeCategory::*;

        match self {
            AttributeValue::Origin(_) => Some(WellKnownMandatory),
            AttributeValue::AsPath(_) => Some(WellKnownMandatory),
            AttributeValue::As4Path(_) => Some(OptionalTransitive),
            AttributeValue::NextHop(_) => Some(WellKnownMandatory),
            AttributeValue::MultiExitDiscriminator(_) => Some(OptionalNonTransitive),
            AttributeValue::LocalPreference(_) => Some(WellKnownDiscretionary),
            AttributeValue::OnlyToCustomer(_) => Some(OptionalTransitive),
            AttributeValue::AtomicAggregate => Some(WellKnownDiscretionary),
            AttributeValue::Aggregator { .. } => Some(OptionalTransitive),
            AttributeValue::As4Aggregator { .. } => Some(OptionalTransitive),
            AttributeValue::Communities(_) => Some(OptionalTransitive),
            AttributeValue::ExtendedCommunities(_) => Some(OptionalTransitive),
            AttributeValue::LargeCommunities(_) => Some(OptionalTransitive),
            AttributeValue::Ipv6AddressSpecificExtendedCommunities(_) => Some(OptionalTransitive),
            AttributeValue::OriginatorId(_) => Some(OptionalNonTransitive),
            AttributeValue::Clusters(_) => Some(OptionalNonTransitive),
            AttributeValue::MpReachNlri(_) => Some(OptionalNonTransitive),
            AttributeValue::MpUnreachNlri(_) => Some(OptionalNonTransitive),
            AttributeValue::LinkState(_) => Some(OptionalNonTransitive),
            AttributeValue::TrafficEngineering(_) => Some(OptionalNonTransitive),
            AttributeValue::Aigp(_) => Some(OptionalNonTransitive),
            AttributeValue::BfdDiscriminator(_) => Some(OptionalTransitive),
            AttributeValue::BgpPrefixSid(_) => Some(OptionalTransitive),
            AttributeValue::Bier(_) => Some(OptionalTransitive),
            AttributeValue::Sfp(_) => Some(OptionalTransitive),
            AttributeValue::DomainPath(_) => Some(OptionalTransitive),
            AttributeValue::TunnelEncapsulation(_) => Some(OptionalTransitive),
            AttributeValue::BgpsecPath(_) => Some(OptionalNonTransitive),
            AttributeValue::Nhc(_) => Some(OptionalTransitive),
            AttributeValue::AttrSet(_) => Some(OptionalTransitive),
            _ => None,
        }
    }

    /// Get flags based on the attribute type. The [AttrFlags::EXTENDED] is not taken into account
    /// when determining the correct flags.
    pub fn default_flags(&self) -> AttrFlags {
        match self.attr_category() {
            None => AttrFlags::OPTIONAL | AttrFlags::PARTIAL | AttrFlags::TRANSITIVE,
            Some(AttributeCategory::WellKnownMandatory) => AttrFlags::TRANSITIVE,
            Some(AttributeCategory::WellKnownDiscretionary) => AttrFlags::TRANSITIVE,
            Some(AttributeCategory::OptionalTransitive) => {
                AttrFlags::OPTIONAL | AttrFlags::TRANSITIVE
            }
            Some(AttributeCategory::OptionalNonTransitive) => AttrFlags::OPTIONAL,
        }
    }
}

#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
pub struct AttrRaw {
    pub code: u8,
    /// `bytes::Bytes` has no ts-rs impl; it serializes as a JSON byte array.
    #[cfg_attr(feature = "ts-rs", ts(type = "number[]"))]
    pub bytes: Bytes,
}

impl AttrRaw {
    /// Map the raw wire code back to an `AttrType`.
    ///
    /// For `Raw` variants (known-but-unparsed codes like `PMSI_TUNNEL`),
    /// this returns the concrete `AttrType` variant (e.g. `AttrType::PMSI_TUNNEL`).
    /// For `Deprecated` and `Unknown` variants, this returns `AttrType::Unknown(code)`.
    pub fn attr_type(&self) -> AttrType {
        AttrType::from(self.code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::str::FromStr;

    #[test]
    fn test_attr_type() {
        let attr_value = AttributeValue::Origin(Origin::IGP);
        assert_eq!(attr_value.attr_type(), AttrType::ORIGIN);
    }

    #[test]
    fn test_attr_category() {
        let attr_value = AttributeValue::Origin(Origin::IGP);
        let category = attr_value.attr_category().unwrap();
        assert_eq!(category, AttributeCategory::WellKnownMandatory);
    }

    #[test]
    fn test_default_flags() {
        let attr_value = AttributeValue::Origin(Origin::IGP);
        let flags = attr_value.default_flags();
        assert_eq!(flags, AttrFlags::TRANSITIVE);
    }

    #[test]
    fn test_ipv6_extended_communities_iter_and_category() {
        let community = Ipv6AddrExtCommunity {
            community_type: ExtendedCommunityType::TransitiveTwoOctetAs,
            subtype: 0,
            global_admin: "2001:db8::1".parse().unwrap(),
            local_admin: [0, 1],
        };
        let attributes = Attributes::from_iter(vec![
            AttributeValue::Ipv6AddressSpecificExtendedCommunities(vec![community; 13]),
        ]);

        let collected: Vec<_> = attributes.iter_communities().collect();
        assert_eq!(collected.len(), 13);
        assert!(matches!(collected[0], MetaCommunity::Ipv6Extended(_)));

        let attribute = attributes
            .get_attr(AttrType::IPV6_ADDRESS_SPECIFIC_EXTENDED_COMMUNITIES)
            .unwrap();
        assert_eq!(
            attribute.value.attr_category(),
            Some(AttributeCategory::OptionalTransitive)
        );
        assert_eq!(
            attribute.flag,
            AttrFlags::OPTIONAL | AttrFlags::TRANSITIVE,
            "type 25 is optional transitive (RFC 5701 section 2)"
        );
    }

    #[test]
    fn test_from_iter_attribute_value_uses_default_flags() {
        let attributes = Attributes::from_iter(vec![
            AttributeValue::Origin(Origin::IGP),
            AttributeValue::AsPath(AsPath::new()),
        ]);

        assert_eq!(
            attributes.get_attr(AttrType::ORIGIN).unwrap().flag,
            AttrFlags::TRANSITIVE
        );
        assert_eq!(
            attributes.get_attr(AttrType::AS_PATH).unwrap().flag,
            AttrFlags::TRANSITIVE
        );
    }

    #[test]
    fn test_get_attr() {
        let attribute = Attribute {
            value: AttributeValue::Origin(Origin::IGP),
            flag: AttrFlags::TRANSITIVE,
        };

        let mut attributes = Attributes::default();
        attributes.add_attr(attribute.clone());

        assert_eq!(attributes.get_attr(AttrType::ORIGIN), Some(attribute));
    }

    #[test]
    fn test_has_attr() {
        let attribute = Attribute {
            value: AttributeValue::Origin(Origin::IGP),
            flag: AttrFlags::TRANSITIVE,
        };

        let mut attributes = Attributes::default();
        attributes.add_attr(attribute);

        assert!(attributes.has_attr(AttrType::ORIGIN));
    }

    #[test]
    fn test_getting_all_attributes() {
        let mut attributes = Attributes::default();
        attributes.add_attr(Attribute {
            value: AttributeValue::Origin(Origin::IGP),
            flag: AttrFlags::TRANSITIVE,
        });
        attributes.add_attr(Attribute {
            value: AttributeValue::AsPath(AsPath::new()),
            flag: AttrFlags::TRANSITIVE,
        });
        attributes.add_attr(Attribute {
            value: AttributeValue::NextHop(IpAddr::from_str("10.0.0.0").unwrap()),
            flag: AttrFlags::TRANSITIVE,
        });
        attributes.add_attr(Attribute {
            value: AttributeValue::MultiExitDiscriminator(1),
            flag: AttrFlags::TRANSITIVE,
        });

        attributes.add_attr(Attribute {
            value: AttributeValue::LocalPreference(1),
            flag: AttrFlags::TRANSITIVE,
        });
        attributes.add_attr(Attribute {
            value: AttributeValue::OnlyToCustomer(Asn::new_32bit(1)),
            flag: AttrFlags::TRANSITIVE,
        });
        attributes.add_attr(Attribute {
            value: AttributeValue::AtomicAggregate,
            flag: AttrFlags::TRANSITIVE,
        });
        attributes.add_attr(Attribute {
            value: AttributeValue::Clusters(vec![1, 2, 3]),
            flag: AttrFlags::TRANSITIVE,
        });
        attributes.add_attr(Attribute {
            value: AttributeValue::Aggregator {
                asn: Asn::new_32bit(1),
                id: Ipv4Addr::from_str("0.0.0.0").unwrap(),
            },
            flag: AttrFlags::TRANSITIVE,
        });
        attributes.add_attr(Attribute {
            value: AttributeValue::OriginatorId(Ipv4Addr::from_str("0.0.0.0").unwrap()),
            flag: AttrFlags::TRANSITIVE,
        });

        assert_eq!(attributes.origin(), Origin::IGP);
        assert_eq!(attributes.as_path(), Some(&AsPath::new()));
        assert_eq!(
            attributes.next_hop(),
            Some(IpAddr::from_str("10.0.0.0").unwrap())
        );
        assert_eq!(attributes.multi_exit_discriminator(), Some(1));
        assert_eq!(attributes.local_preference(), Some(1));
        assert_eq!(attributes.only_to_customer(), Some(Asn::new_32bit(1)));
        assert!(attributes.atomic_aggregate());
        assert_eq!(attributes.clusters(), Some(vec![1_u32, 2, 3].as_slice()));
        assert_eq!(
            attributes.aggregator(),
            Some((Asn::new_32bit(1), Ipv4Addr::from_str("0.0.0.0").unwrap()))
        );
        assert_eq!(
            attributes.origin_id(),
            Some(Ipv4Addr::from_str("0.0.0.0").unwrap())
        );

        let aspath_attr = attributes.get_attr(AttrType::AS_PATH).unwrap();
        assert!(aspath_attr.is_transitive());
        assert!(!aspath_attr.is_extended());
        assert!(!aspath_attr.is_partial());
        assert!(!aspath_attr.is_optional());

        for attr in attributes.iter() {
            println!("{attr:?}");
        }
    }

    #[test]
    fn test_from() {
        let origin = Origin::IGP;
        let attr_value = AttributeValue::from(origin);
        assert_eq!(attr_value, AttributeValue::Origin(Origin::IGP));

        let aspath = AsPath::new();
        let attr_value = AttributeValue::from(aspath);
        assert_eq!(attr_value, AttributeValue::AsPath(AsPath::new()));
    }

    #[test]
    fn test_well_known_mandatory_attrs() {
        let origin_attr = AttributeValue::Origin(Origin::IGP);
        assert_eq!(
            origin_attr.attr_category(),
            Some(AttributeCategory::WellKnownMandatory)
        );
        let as_path_attr = AttributeValue::AsPath(AsPath::new());
        assert_eq!(
            as_path_attr.attr_category(),
            Some(AttributeCategory::WellKnownMandatory)
        );
        let next_hop_attr = AttributeValue::NextHop(IpAddr::from_str("10.0.0.0").unwrap());
        assert_eq!(
            next_hop_attr.attr_category(),
            Some(AttributeCategory::WellKnownMandatory)
        );
    }

    #[test]
    fn test_well_known_discretionary_attrs() {
        let atomic_aggregate_attr = AttributeValue::AtomicAggregate;
        assert_eq!(
            atomic_aggregate_attr.attr_category(),
            Some(AttributeCategory::WellKnownDiscretionary)
        );
        // RFC 4271 §5.1.5: LOCAL_PREF is well-known discretionary (not mandatory).
        let local_preference_attr = AttributeValue::LocalPreference(1);
        assert_eq!(
            local_preference_attr.attr_category(),
            Some(AttributeCategory::WellKnownDiscretionary)
        );
    }

    #[test]
    fn test_optional_transitive_attrs() {
        let as4_path_attr = AttributeValue::As4Path(AsPath::new());
        assert_eq!(
            as4_path_attr.attr_type(),
            AttrType::AS4_PATH,
            "AS4_PATH must map to wire type 17"
        );
        assert_eq!(
            as4_path_attr.attr_category(),
            Some(AttributeCategory::OptionalTransitive)
        );
        let aggregator_attr = AttributeValue::Aggregator {
            asn: Asn::new_32bit(1),
            id: Ipv4Addr::from_str("0.0.0.0").unwrap(),
        };
        assert_eq!(
            aggregator_attr.attr_category(),
            Some(AttributeCategory::OptionalTransitive)
        );
        let only_to_customer_attr = AttributeValue::OnlyToCustomer(Asn::new_32bit(1));
        assert_eq!(
            only_to_customer_attr.attr_category(),
            Some(AttributeCategory::OptionalTransitive)
        );
        let communities_attr =
            AttributeValue::Communities(vec![Community::Custom(Asn::new_32bit(1), 1)]);
        assert_eq!(
            communities_attr.attr_category(),
            Some(AttributeCategory::OptionalTransitive)
        );
        let extended_communities_attr =
            AttributeValue::ExtendedCommunities(vec![ExtendedCommunity::Raw([0; 8])]);
        assert_eq!(
            extended_communities_attr.attr_category(),
            Some(AttributeCategory::OptionalTransitive)
        );
        let large_communities_attr =
            AttributeValue::LargeCommunities(vec![LargeCommunity::new(1, [1, 1])]);
        assert_eq!(
            large_communities_attr.attr_category(),
            Some(AttributeCategory::OptionalTransitive)
        );
        let as4_aggregator_attr = AttributeValue::As4Aggregator {
            asn: Asn::new_32bit(1),
            id: Ipv4Addr::from_str("0.0.0.0").unwrap(),
        };
        assert_eq!(
            as4_aggregator_attr.attr_type(),
            AttrType::AS4_AGGREGATOR,
            "AS4_AGGREGATOR must map to wire type 18"
        );
        assert_eq!(
            as4_aggregator_attr.attr_category(),
            Some(AttributeCategory::OptionalTransitive)
        );
    }

    #[test]
    fn test_new_attribute_attr_categories() {
        // BFD Discriminator (RFC 9026): Optional Transitive
        assert_eq!(
            AttributeValue::BfdDiscriminator(BfdDiscriminatorAttribute {
                mode: 1,
                discriminator: 0,
                tlvs: vec![],
            })
            .attr_category(),
            Some(AttributeCategory::OptionalTransitive)
        );
        // BGP Prefix-SID (RFC 8669): Optional Transitive
        assert_eq!(
            AttributeValue::BgpPrefixSid(BgpPrefixSidAttribute { tlvs: vec![] }).attr_category(),
            Some(AttributeCategory::OptionalTransitive)
        );
        // BIER (RFC 9793): Optional Transitive
        assert_eq!(
            AttributeValue::Bier(BierAttribute { tlvs: vec![] }).attr_category(),
            Some(AttributeCategory::OptionalTransitive)
        );
        // SFP (RFC 9015): Optional Transitive
        assert_eq!(
            AttributeValue::Sfp(SfpAttribute { tlvs: vec![] }).attr_category(),
            Some(AttributeCategory::OptionalTransitive)
        );
        // BGP Domain Path (RFC 10039): Optional Transitive
        assert_eq!(
            AttributeValue::DomainPath(DomainPathAttribute { segments: vec![] }).attr_category(),
            Some(AttributeCategory::OptionalTransitive)
        );
        // Next Hop-Dependent Characteristics (RFC 10093): Optional Transitive
        assert_eq!(
            AttributeValue::Nhc(NhcAttribute {
                afi: 1,
                safi: 1,
                next_hop: vec![],
                characteristics: vec![],
            })
            .attr_category(),
            Some(AttributeCategory::OptionalTransitive)
        );
        assert_eq!(
            AttributeValue::Nhc(NhcAttribute {
                afi: 1,
                safi: 1,
                next_hop: vec![],
                characteristics: vec![],
            })
            .attr_type(),
            AttrType::NEXT_HOP_DEPENDENT_CHARACTERISTIC
        );
    }

    #[test]
    fn test_optional_non_transitive_attrs() {
        let multi_exit_discriminator_attr = AttributeValue::MultiExitDiscriminator(1);
        assert_eq!(
            multi_exit_discriminator_attr.attr_category(),
            Some(AttributeCategory::OptionalNonTransitive)
        );
        let originator_id_attr =
            AttributeValue::OriginatorId(Ipv4Addr::from_str("0.0.0.0").unwrap());
        assert_eq!(
            originator_id_attr.attr_category(),
            Some(AttributeCategory::OptionalNonTransitive)
        );
        let clusters_attr = AttributeValue::Clusters(vec![1, 2, 3]);
        assert_eq!(
            clusters_attr.attr_category(),
            Some(AttributeCategory::OptionalNonTransitive)
        );
        let mp_unreach_nlri_attr = AttributeValue::MpReachNlri(Nlri::new_unreachable(
            NetworkPrefix::from_str("10.0.0.0/24").unwrap(),
        ));
        assert_eq!(
            mp_unreach_nlri_attr.attr_category(),
            Some(AttributeCategory::OptionalNonTransitive)
        );

        let mp_reach_nlri_attr = AttributeValue::MpUnreachNlri(Nlri::new_unreachable(
            NetworkPrefix::from_str("10.0.0.0/24").unwrap(),
        ));
        assert_eq!(
            mp_reach_nlri_attr.attr_category(),
            Some(AttributeCategory::OptionalNonTransitive)
        );

        let traffic_engineering_attr = AttributeValue::TrafficEngineering(TrafficEngineering {
            switching_capability: 1,
            encoding: 1,
            reserved: 0,
            max_lsp_bandwidth: [0.0; 8],
            switching_capability_specific: Bytes::new(),
        });

        assert_eq!(
            traffic_engineering_attr.attr_category(),
            Some(AttributeCategory::OptionalNonTransitive)
        );

        assert_eq!(
            traffic_engineering_attr.default_flags(),
            AttrFlags::OPTIONAL
        );
    }

    #[test]
    #[cfg(feature = "serde")]
    fn test_serde() {
        let attributes = Attributes::from_iter(vec![
            Attribute {
                value: AttributeValue::Origin(Origin::IGP),
                flag: AttrFlags::TRANSITIVE,
            },
            Attribute {
                value: AttributeValue::AsPath(AsPath::new()),
                flag: AttrFlags::TRANSITIVE,
            },
        ]);

        let serialized = serde_json::to_string(&attributes).unwrap();
        let deserialized: Attributes = serde_json::from_str(&serialized).unwrap();

        assert_eq!(attributes, deserialized);
    }

    #[test]
    fn test_as_path_accessors() {
        let mut attributes = Attributes::default();
        assert_eq!(attributes.as_path(), None);
        assert_eq!(attributes.as4_path(), None);
        assert_eq!(attributes.effective_as_path(), None);

        attributes.add_attr(AttributeValue::AsPath(AsPath::from_sequence([23456, 64497])).into());
        assert_eq!(
            attributes
                .as_path()
                .map(|p| p.to_u32_vec_opt(false).unwrap()),
            Some(vec![23456, 64497])
        );
        assert_eq!(attributes.as4_path(), None);
        assert_eq!(
            attributes
                .effective_as_path()
                .unwrap()
                .to_u32_vec_opt(false)
                .unwrap(),
            vec![23456, 64497]
        );

        attributes.add_attr(AttributeValue::As4Path(AsPath::from_sequence([65536, 64497])).into());
        assert_eq!(
            attributes
                .as4_path()
                .map(|p| p.to_u32_vec_opt(false).unwrap()),
            Some(vec![65536, 64497])
        );
        // RFC 6793 §4.2.3: leading ASes from AS_PATH, trailing ASes from AS4_PATH.
        assert_eq!(
            attributes
                .effective_as_path()
                .unwrap()
                .to_u32_vec_opt(false)
                .unwrap(),
            vec![65536, 64497]
        );

        // An AS4_PATH without an AS_PATH is returned as-is.
        let mut attributes = Attributes::default();
        attributes.add_attr(AttributeValue::As4Path(AsPath::from_sequence([65536, 64497])).into());
        assert_eq!(attributes.as_path(), None);
        assert_eq!(
            attributes
                .effective_as_path()
                .unwrap()
                .to_u32_vec_opt(false)
                .unwrap(),
            vec![65536, 64497]
        );
    }

    /// A 4-octet aggregating AS travels as AS_TRANS in AGGREGATOR with the real value in
    /// AS4_AGGREGATOR (RFC 6793 §4.2.3), so the AS4 copy is the effective one.
    #[test]
    fn test_select_aggregator_takes_the_as4_value_behind_as_trans() {
        let as_trans = (Asn::new_16bit(23456), Ipv4Addr::new(192, 0, 2, 1));
        let as4 = (Asn::new_32bit(65010), Ipv4Addr::new(192, 0, 2, 2));
        assert_eq!(select_aggregator(Some(as_trans), Some(as4)), Some(as4));
        // Without the AS4 copy, AS_TRANS is all there is to report.
        assert_eq!(select_aggregator(Some(as_trans), None), Some(as_trans));
    }

    /// The answer must not depend on the order the two attributes arrived in: a block may carry
    /// AS4_AGGREGATOR before the AGGREGATOR that holds AS_TRANS.
    #[test]
    fn test_aggregator_accessor_ignores_attribute_order() {
        let as_trans = || AttributeValue::Aggregator {
            asn: Asn::new_16bit(23456),
            id: Ipv4Addr::new(192, 0, 2, 1),
        };
        let as4 = || AttributeValue::As4Aggregator {
            asn: Asn::new_32bit(65010),
            id: Ipv4Addr::new(192, 0, 2, 2),
        };
        let expected = Some((Asn::new_32bit(65010), Ipv4Addr::new(192, 0, 2, 2)));
        assert_eq!(
            Attributes::from_iter(vec![as_trans(), as4()]).aggregator(),
            expected
        );
        assert_eq!(
            Attributes::from_iter(vec![as4(), as_trans()]).aggregator(),
            expected
        );
    }

    /// An AGGREGATOR that is not AS_TRANS already names the aggregating AS, so a coexisting
    /// AS4_AGGREGATOR does not replace it.
    #[test]
    fn test_select_aggregator_keeps_a_real_aggregator() {
        let aggregator = (Asn::new_16bit(64500), Ipv4Addr::new(192, 0, 2, 1));
        let as4 = (Asn::new_32bit(65010), Ipv4Addr::new(192, 0, 2, 2));
        assert_eq!(
            select_aggregator(Some(aggregator), Some(as4)),
            Some(aggregator)
        );
    }

    /// AS4_AGGREGATOR stands alone when AGGREGATOR is absent, and two absences have no answer.
    #[test]
    fn test_select_aggregator_uses_as4_aggregator_alone() {
        let as4 = (Asn::new_32bit(65010), Ipv4Addr::new(192, 0, 2, 2));
        assert_eq!(select_aggregator(None, Some(as4)), Some(as4));
        assert_eq!(select_aggregator(None, None), None);
    }
}
