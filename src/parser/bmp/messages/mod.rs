//! BMP message parsing.
//!
//! <https://datatracker.ietf.org/doc/html/rfc7854>

pub use headers::*;
pub use initiation_message::*;
pub use peer_down_notification::*;
pub use peer_up_notification::*;
pub use route_mirroring::*;
pub use route_monitoring::*;
pub use stats_report::*;
pub use termination_message::*;
pub use tlv::*;

pub(crate) mod headers;
pub(crate) mod initiation_message;
pub(crate) mod peer_down_notification;
pub(crate) mod peer_up_notification;
pub(crate) mod route_mirroring;
pub(crate) mod route_monitoring;
pub(crate) mod stats_report;
pub(crate) mod termination_message;
pub(crate) mod tlv;

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BmpMessage {
    pub common_header: BmpCommonHeader,
    pub per_peer_header: Option<BmpPerPeerHeader>,
    pub message_body: BmpMessageBody,
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum BmpMessageBody {
    PeerUpNotification(PeerUpNotification),
    PeerDownNotification(PeerDownNotification),
    InitiationMessage(InitiationMessage),
    TerminationMessage(TerminationMessage),
    RouteMonitoring(RouteMonitoring),
    RouteMirroring(RouteMirroring),
    StatsReport(StatsReport),
}

impl BmpMessage {
    /// Validation findings for this BMP message.
    ///
    /// Context-free findings come from the per-message decoders (RFC 7854,
    /// RFC 9736, RFC 9972); when a Per-Peer Header is present its Peer Type is
    /// applied to the RFC 9069 Loc-RIB checks and the RFC 9972 scope rules.
    pub fn validation_warnings(&self) -> Vec<crate::error::BgpValidationWarning> {
        use crate::error::BgpValidationWarning as W;
        use crate::models::capabilities::BgpCapabilityType;
        use crate::models::BgpMessage;
        let mut warnings = Vec::new();
        let peer_type = self.per_peer_header.as_ref().map(|header| header.peer_type);
        match &self.message_body {
            BmpMessageBody::InitiationMessage(message) => {
                warnings.extend(message.validation_warnings())
            }
            BmpMessageBody::TerminationMessage(message) => {
                warnings.extend(message.validation_warnings())
            }
            BmpMessageBody::RouteMirroring(message) => {
                warnings.extend(message.validation_warnings())
            }
            BmpMessageBody::StatsReport(report) => {
                warnings.extend(report.validation_warnings_with_peer_type(peer_type))
            }
            BmpMessageBody::PeerUpNotification(message) => {
                warnings.extend(message.validation_warnings());
                if peer_type == Some(BmpPeerType::LocalRib) {
                    // RFC 9069 §5.2: the fabricated Sent OPEN MUST include the
                    // 4-octet ASN capability, and the Received OPEN repeats
                    // that same Sent OPEN.
                    let missing_four_octet_as = |message: &BgpMessage| match message {
                        BgpMessage::Open(open) => !open.capabilities().any(|capability| {
                            capability.ty
                                == BgpCapabilityType::SUPPORT_FOR_4_OCTET_AS_NUMBER_CAPABILITY
                        }),
                        _ => false,
                    };
                    if missing_four_octet_as(&message.sent_open)
                        || missing_four_octet_as(&message.received_open)
                    {
                        warnings.push(W::BmpLocalRibPeerUpMissingFourOctetAs);
                    }
                    // RFC 9069 §6.1.1: each emulated peer MUST send a Peer Up
                    // whose OPEN indicates the address family capabilities.
                    let has_mp = |message: &BgpMessage| match message {
                        BgpMessage::Open(open) => open.capabilities().any(|capability| {
                            capability.ty == BgpCapabilityType::MULTIPROTOCOL_EXTENSIONS_FOR_BGP_4
                        }),
                        _ => false,
                    };
                    if !has_mp(&message.sent_open) || !has_mp(&message.received_open) {
                        warnings.push(W::BmpLocalRibPeerUpMissingAddressFamily);
                    }
                }
            }
            BmpMessageBody::PeerDownNotification(message) => {
                // RFC 9069 §5.3: the Loc-RIB Peer Down MUST use reason code 6.
                if peer_type == Some(BmpPeerType::LocalRib)
                    && message.reason != PeerDownReason::LocalSystemClosedTlvDataFollows
                {
                    warnings.push(W::BmpLocalRibPeerDownInvalidReason {
                        reason: u8::from(message.reason),
                    });
                }
            }
            BmpMessageBody::RouteMonitoring(_) => {
                // RFC 9069 §4.2: locally sourced routes MUST be conveyed using
                // the Loc-RIB Instance Peer Type. The L flag alone marks every
                // post-policy Adj-RIB-In/Out message (RFC 7854 §5), so only the
                // deprecated RFC 7854 §8.2 locally-originated signature is
                // flagged here: L set, O clear, and a zero-filled Peer Address
                // (no remote session). An empty AS_PATH is also normal for
                // iBGP routes and is not evidence by itself.
                if peer_type != Some(BmpPeerType::LocalRib) {
                    if let Some(header) = &self.per_peer_header {
                        if let crate::parser::bmp::messages::PerPeerFlags::PeerFlags(flags) =
                            header.peer_flags
                        {
                            let locally_originated_signature = flags
                                .contains(crate::parser::bmp::messages::PeerFlags::IS_POST_POLICY)
                                && !flags.contains(
                                    crate::parser::bmp::messages::PeerFlags::IS_ADJ_RIB_OUT,
                                )
                                && header.peer_ip.is_unspecified();
                            if locally_originated_signature {
                                warnings.push(W::BmpLocallySourcedRouteNotLocalRib);
                            }
                        }
                    }
                }
            }
        }
        warnings
    }
}
