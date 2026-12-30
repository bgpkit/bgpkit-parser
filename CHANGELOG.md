# Changelog

All notable changes to this project will be documented in this file.

## Unreleased

### Breaking changes

* **Validation warnings and rule metadata**: `BgpValidationWarning` is `#[non_exhaustive]` and grows to 110 variants; `validation_rules()` lists all of them, `rule()` is an exhaustive match, and `BgpValidationWarning.ts` is regenerated. Downstream exhaustive matches and TS consumers need the new arms. `ParserError` gains `MalformedFlowSpecNlri` and `MalformedBgpsecPath`; `FlowSpecError` gains `EmptyComponents`.
* **Public enum and struct additions**: new variants in `AttributeValue` (`BgpsecPath`), `CapabilityValue` (`Bgpsec`, `LongLivedGracefulRestart`, `EnhancedRouteRefresh`), `Safi` (`ClassfulTransport`), `NextHopAddress` (`VpnIpv4`), `ExtendedCommunity` (`TransportClassRouteTarget`, `Color`), `ExtendedCommunityType`, `TableDumpV2Type` (`RibGenericAddPath`), `TunnelType::Unknown`, `SubTlvType::Unknown`; downstream exhaustive matches need the new arms. New fields on existing serialized structs carry `serde(default)` so older JSON still deserializes: `Nlri::ct_nlris`, `GracefulRestartCapability::n_bit`, `RibGenericEntries::path_id` (struct literals still need the fields). `FlowSpecNlri::route_distinguisher` and `PeerUpNotification::raw_tlvs` keep their existing `serde(default)`.
* **Tunnel Encapsulation enums**: `TunnelType` and `SubTlvType` no longer derive `num_enum` `FromPrimitive`/`IntoPrimitive`; use `From<u16> for TunnelType`, `From<TunnelType> for u16`, `From<u8> for SubTlvType`, `From<SubTlvType> for u8`. `get_color()` and `get_tunnel_egress_endpoint()` now require the RFC 9012 8-octet Color and 6/10/22-octet endpoint layouts.
* **Rendering and wire-parity changes for existing inputs**: Extended Community 0x030b (Color) now displays as `color:<flags>:<color>` and the 0x0a/0x4a subtype 0x02 Transport Class Route Target as `transport-target:<reserved>:<tc_id>` (previously opaque hex `3:11:...` / `10:2:...`), changing PSV/serde/`Display` output for those communities. On receipt, duplicate BGP Large Communities are removed (RFC 8092 §3) and a Link Bandwidth Extended Community carrying a negative value is ignored (RFC 10005 §4), so the parsed attribute list and re-encoded bytes differ from the wire for those inputs. `tests/fixtures/decoder_golden.tsv` is regenerated: four fixtures pick up the multiple-Capabilities-parameter warning; PSV output is unchanged outside the community forms above.
* **`AttributeValue::default_flags()` for Tunnel Encapsulation**: `TunnelEncapsulation` is now classified optional transitive, so constructed attributes no longer set the PARTIAL bit.
* **Effective AS path consistency (RFC 6793 §4.2.3/§6)**: `AS4_PATH` is kept lossless with any `AS_CONFED_SEQUENCE`/`AS_CONFED_SET` segments (the `As4PathConfedSegmentsDiscarded` finding is now `ValidationAction::None`), and confederation removal happens in one shared merge that also applies the non-`AS_TRANS` `AGGREGATOR` rule across the owned element iterator, the borrowed element view, the route iterator and `Attributes::effective_as_path()`. `tests/fixtures/decoder_golden.tsv` is regenerated: one fixture (`rrc15/2010.02/updates.20100227.1600.gz`) changes its PSV hash because its elements now report the correctly merged AS path; warning counts are unchanged.
* **Lossless Raw fallback for malformed Tunnel Encapsulation and Prefix-SID attributes**: a Tunnel Encapsulation attribute with trailing octets, no valid Tunnel TLV, a zero-length Tunnel TLV or a malformed Tunnel Egress Endpoint, and a BGP Prefix-SID attribute with a truncated TLV header or overrunning TLV length, now stay `AttributeValue::Raw` with one specific finding instead of a partially decoded typed value plus a generic attribute error.
* **Classful Transport, Flow-Spec and RIB_GENERIC behavior changes**: `ClassfulTransportNlri` gains `withdrawal_compat` and MP_UNREACH_NLRI withdrawals (RFC 8277 §2.4) decode and re-encode; Classful Transport ADD-PATH routes now count as routes in ADD-PATH consistency checks; `RIB_GENERIC`/`RIB_GENERIC_ADDPATH` accept only the IPv4/IPv6 Unicast/Multicast prefix families (other families return `ParserError::Unsupported`), RIB_GENERIC_ADDPATH entry attributes decode as ADD-PATH-enabled, its encoder checks the record subtype against `path_id`, and `NEXT_HOP` mandatory validation is limited to classic IPv4 families; Flow-Spec NLRI with zero components or an IPv4 Flow Label component is malformed, Flow-Spec next-hop bytes are ignored by next-hop validation, and Flow-Spec encoding rejects invalid operator value lengths, family mismatches and SAFI/RD mismatches with `EncodingError`.

### Added

 **RFC 8205 BGPsec capability and BGPsec_PATH attribute gaps closed**: capability code 7 now decodes to `CapabilityValue::Bgpsec(BgpsecCapability)` (`version`, Direction `send`, preserved `unassigned` bits and `afi`, 3-octet value) and its value is included in the malformed-capability check (`MalformedCapabilityValue { capability_code: 7 }`, `SessionReset`) when the length is not 3 (RFC 8205 §2.1). Path attribute type 33 now decodes to `AttributeValue::BgpsecPath(BgpsecPathAttribute)` with `BgpsecSecurePathSegment` (pCount, raw Flags with `confed_segment()`/`unassigned_flags()`, 4-octet AS Number), `BgpsecSignatureBlock` (Algorithm Suite Identifier, `BgpsecSignatureSegment`s with 20-octet SKI and signature bytes) and re-encodes byte-identically; malformed Secure_Path/Signature_Block lengths, an empty Secure_Path or no/more than two Signature_Blocks stay raw with `BgpsecPathMalformed` (`bgpsec_path_malformed`, treat-as-withdraw). UPDATE validation suppresses `MissingWellKnownAttribute(AS_PATH)` for BGPsec UPDATEs (RFC 8205 §5.2 replaces the AS_PATH checks) and reports the single-message findings: `BgpsecPathWithAsPath` (`bgpsec_path_with_as_path`, §3/§4.1/§5.2), `BgpsecPrefixNotInMpReach` (`bgpsec_prefix_not_in_mp_reach`, §4.1), `BgpsecUpdateMultiplePrefixes` (`bgpsec_update_multiple_prefixes`, §4.1), `BgpsecSignatureSegmentCountMismatch` (`bgpsec_signature_segment_count_mismatch`, §3.2/§5.2) and the sender-side `BgpsecSecurePathUnassignedFlags` (`bgpsec_secure_path_unassigned_flags`, §3.1), all treat-as-withdraw except the last (`None`). A decoded BGPSEC_PATH is no longer listed in `BgpElem::unknown`; `validation_rules()` grows to 86 rules and exhaustive `BgpValidationWarning` matches and `BgpValidationWarning.ts` consumers need the new arms. Session negotiation, peer-AS and confederation checks, pCount=0 policy, local-AS loop detection and signature verification need context outside a single MRT message and stay out of the parser.
* **RFC 9832 Classful Transport, RFC 9494 LLGR, RFC 9003 shutdown communication, RFC 9972 BMP statistics and remaining RFC gaps closed**: BGP Classful Transport (SAFI 76) NLRI now decodes into `Nlri::ct_nlris` (`ClassfulTransportNlri` carrying labels, Route Distinguisher, prefix and ADD-PATH path identifier) and re-encodes; `Safi::ClassfulTransport = 76`, `NextHopAddress::VpnIpv4`, the RFC 9832 §6.2 next-hop length set and §4.3 Transport Class Route Target extended community (`ExtendedCommunity::TransportClassRouteTarget`, type 0x0a/0x4a subtype 0x02 with Reserved preserved) are typed, an invalid subtype stays raw and emits `TransportClassInvalidExtendedCommunity` (treat-as-withdraw), the transitive Transport Class wins over the non-transitive one (`Attributes::effective_transport_class_id()`), colored Flow-Spec Mapping Communities decode to `ExtendedCommunity::Color` (`Attributes::color()`), a BGP CT route with a non-zero SRv6 SID Structure transposition emits `ClassfulTransportPrefixSidTransposition`, and an IPv4/IPv6 next-hop length outside RFC 9832 §6.2 is a session-reset `MpReachNextHopLengthMismatch`. The LLGR capability (code 71) decodes to `CapabilityValue::LongLivedGracefulRestart(LongLivedGracefulRestartCapability)` with AFI/SAFI/F-bit/24-bit LLST tuples, a malformed length or SAFI stays raw with `MalformedCapabilityValue`, and an LLGR capability without Graceful Restart emits `LlgrWithoutGracefulRestart` and is disregarded by `BgpOpenMessage::long_lived_graceful_restart_capability()`. OPEN gains `capabilities()`; the Graceful Restart capability gains the RFC 8538 `n_bit` (`with_n_bit`, decoded from 0x4000, encoded) and `BgpNotificationMessage` gains `shutdown_communication()` (RFC 9003), `encapsulated_notification()` (RFC 8538 Hard Reset), `max_prefixes_reached()` (RFC 4486), `unexpected_message_type()` (RFC 6608) and `validation_warnings()` with the new `InvalidShutdownCommunicationSubcode`, `ShutdownCommunicationMalformedLength`, `ShutdownCommunicationInvalidUtf8` and `UnexpectedMessageTypeDataLength` findings. ROUTE-REFRESH gains `BgpRouteRefreshMessage::orfs()` with the new `models::bgp::orf` `RouteRefreshOrf` / `RouteRefreshOrfBlock` / `RouteRefreshOrfEntry` / `RouteRefreshOrfValue` models decoded on demand while `data` stays raw, and `RouteRefreshOrfInvalidMaxLen` for an Address Prefix ORF Maxlen above the AFI host length (RFC 5292 §2). BMP gains `BmpMessage::validation_warnings()`, `StatsReport::validation_warnings_with_peer_type()`, `PeerUpNotification::address_families()` / `validation_warnings()` and `PeerDownNotification::information_tlvs()`; Statistics Reports validate RFC 9972 statistic lengths, duplicate globals and (AFI, SAFI) pairs, Peer Type scope and global/per-AFI-SAFI count discrepancies; Peer Up validates VRF/Table Name UTF-8 and 1-255 byte length, Loc-RIB 4-octet ASN and address-family capabilities; Loc-RIB Peer Down requires reason 6; a locally sourced route (empty AS_PATH) outside Loc-RIB Peer Type and a GEO_PEER_TABLE coordinate pair mixing NaN with WGS84 (`GeoPeerTable::validation_warnings`, RFC 6397) are flagged; `read_n_bytes_to_string()` now decodes UTF-8 instead of byte-per-character Latin-1. TABLE_DUMP_V2 RIB_GENERIC_ADDPATH (subtype 12) now decodes through `parse_table_dump_v2_message` into `RibGenericEntries` (new `path_id` field, NLRI path identifier, unchanged RIB entries), re-encodes and feeds the element/update/route iterators instead of returning `Unsupported`; `TableDumpV2Type::RibGenericAddPath` is recognized by `dump_type()`. RFC 10085 Flow-Spec routes with a redirect-to-IPv4 community and an AS_SET/AS_CONFED_SET AS_PATH segment emit `FlowSpecRedirectToIpv4Ignored` (community retained losslessly); duplicate BGP Large Communities are removed on receipt and a LARGE_COMMUNITIES length is required to be a non-zero multiple of 12 (`AttributeLengthError`); RFC 2545 next-hop validation rejects IPv4/VPN-IPv6/zero-length next hops for IPv6 NLRI. `BgpValidationWarning` gains 21 variants (rule table grows to 101 entries) and `BgpValidationWarning.ts` is regenerated; downstream exhaustive matches and `Nlri` / `GracefulRestartCapability` / `RibGenericEntries` struct literals need the new arms and fields.
* **RFC 4271bis / RFC 4271 / RFC 6793 / RFC 5492 / RFC 4724 / RFC 7313 / RFC 7854 / RFC 10005 validation gaps closed**: message-header findings that do not prevent parsing (Marker not all 0xFF, Length above 4096 for non-OPEN/KEEPALIVE types, Length disagreeing with the octets present) are reported by the new `parse_bgp_message_with_warnings` / `BgpValidationResult` API and, for UPDATE messages, also appended to `attributes.validation_warnings()` so record-level warning collection sees them; fatal framing errors stay `ParserError`. `BgpValidationWarning` gains `MessageHeaderConnectionNotSynchronized` (`SessionReset`), `MessageHeaderLengthTooLarge` and `MessageHeaderLengthMismatch` (sender-side, `None`). OPEN validation adds `DuplicateCapability`, `MultipleCapabilitiesParameters`, `MultipleGracefulRestartCapabilities` (sender-side, `None`), `UnsupportedOptionalParameter` and `MalformedCapabilityValue` (`SessionReset`); `BgpOpenMessage::effective_asn()` applies the RFC 6793 §4.1 4-octet AS capability in lieu of My AS, and capability code 70 now decodes to `CapabilityValue::EnhancedRouteRefresh` (RFC 7313 §3.1 length 0). AS_PATH/AS4_PATH handling rejects zero-count path segments (RFC 4271 §6.3 Malformed AS_PATH / RFC 4271bis §8.4.5.4, `MalformedAsPath` for AS_PATH, `OptionalAttributeError` attribute discard for AS4_PATH), strips AS_CONFED_SEQUENCE/AS_CONFED_SET segments from AS4_PATH with `As4PathConfedSegmentsDiscarded` (RFC 6793 §3/§6), and `Attributes::effective_as_path()` ignores AS4_PATH when a non-AS_TRANS AGGREGATOR is present (RFC 6793 §4.2.3). NEXT_HOP validation reports invalid host addresses and wrong lengths as `InvalidNextHopAttribute`, flags NEXT_HOP next to MP_REACH_NLRI (`NextHopWithMpReach`, RFC 4271bis §7.1.1) and NEXT_HOP without legacy IPv4 NLRI (`NextHopWithoutLegacyNlri`, §13.3.3); AGGREGATOR whose length does not match the session ASN width is malformed (`OptionalAttributeError`, attribute discard; §8.4.5.8). `BgpUpdateMessage::aggregate_validation_action()` applies the RFC 4271bis §8.4.3.2 missing-NLRI escalation to `SessionReset`, `BgpValidationWarning::update_error()` / `update_notification()` map UPDATE findings to RFC 4271 §6.3 code 3 subcodes, `BgpNotificationMessage::unsupported_capabilities()` decodes RFC 5492 §3/§5 capability TLVs from code 2 subcode 7 Data, and `BgpRouteRefreshMessage::invalid_length_notification()` builds the RFC 7313 §5 NOTIFICATION carrying the complete ROUTE-REFRESH message. Link Bandwidth Extended Communities with a negative value are ignored (RFC 10005 §4); `TABLE_DUMP` encoding rejects 4-octet peer ASNs (RFC 6396 §4.2) and `PEER_INDEX_TABLE` rejects non-UTF-8 view names (§4.3.1); BMP Initiation, Termination, Route Mirroring and Statistics Report gain `validation_warnings()` with `BmpMissingRequiredTlv`, `BmpRouteMirroringNoTlvs`, `BmpRouteMirroringErroredPduWithoutBgpMessage` and `BmpStatsReportEmpty` (RFC 7854). `validation_rules()` grows to 80 rules; exhaustive `BgpValidationWarning` matches and `BgpValidationWarning.ts` consumers need the new arms; the decoder corpus golden warning counts change for four fixtures that carry multiple Capabilities parameters (PSV output unchanged).
* **RFC 9793 BIER, RFC 7311 AIGP and RFC 10093 NHC validation gaps closed**: the BIER decoder validates the §3/§4 structure while keeping the raw TLV list and byte-identical re-encoding: duplicate BIER TLVs for one Sub-domain, MPLS/non-MPLS Encapsulation label/BIFT-id `Max SI` 20-bit overflow, repeated BitString lengths (MPLS Encapsulation ignores that TLV's Encapsulation sub-TLVs; non-MPLS ignores the whole BIER TLV), overlapping label/BIFT-id ranges, duplicate BIER Nexthop sub-TLVs at any nesting level, and sub-TLV length sums that do not match the TLV length or the attribute length (syntactic failure stays raw with `OptionalAttributeError` and attribute discard). AIGP type-1 TLVs must be 11 octets (otherwise the attribute is malformed and discarded) and a first AIGP TLV of `0xffffffffffffffff` emits `AigpMaxMetricValue`. The NHC decoder removes malformed BGPID TLVs and BGPID instances beyond the first (the latter are not re-encoded), flags duplicate identical characteristics and non-increasing characteristic code order (sender-side; receivers still accept any order), a link-local-only next hop without a BGPID, an NHC sent with a next-hop-less family (Flow-Spec), and a header next-hop mismatch against the UPDATE `NEXT_HOP` or `MP_REACH_NLRI` next hop (semantic match on the global IPv6 part). `BgpValidationWarning` gains `BierDuplicateSubDomain` (`bier_duplicate_sub_domain`), `BierEncapSubTlvIgnored` (`bier_encap_sub_tlv_ignored`), `BierEncapSubTlvsIgnored` (`bier_encap_sub_tlvs_ignored`), `BierTlvIgnored` (`bier_tlv_ignored`), `BierDuplicateNexthopSubTlv` (`bier_duplicate_nexthop_sub_tlv`), `AigpMaxMetricValue` (`aigp_max_metric_value`, attribute discard), `NhcNextHopMismatch` (`nhc_next_hop_mismatch`, attribute discard), `NhcLinkLocalNextHopWithoutBgpId` (`nhc_link_local_next_hop_without_bgp_id`, attribute discard), `NhcNextHopLessNlri` (`nhc_next_hop_less_nlri`), `NhcMalformedCharacteristic` (`nhc_malformed_characteristic`), `NhcDuplicateCharacteristic` (`nhc_duplicate_characteristic`), `NhcCharacteristicsOutOfOrder` (`nhc_characteristics_out_of_order`) and `NhcDuplicateBgpId` (`nhc_duplicate_bgp_id`) — 13 new rules, `validation_rules()` now lists 58; exhaustive `BgpValidationWarning` matches and `BgpValidationWarning.ts` consumers need the new arms.
 **RFC 8669 / RFC 9252 BGP Prefix-SID attribute gaps closed**: attribute 40 TLVs are now decoded into typed models while unknown TLV types stay byte-faithful in `BgpPrefixSidAttribute::tlvs`. New accessors decode the RFC 8669 §3.1 Label-Index TLV (`get_label_index()`, `get_label_index_tlv()`), the §3.2 Originator SRGB TLV (`originator_srgb()`, `get_originator_srgb_tlv()`), and the RFC 9252 §2/§3 SRv6 L3/L2 Service TLVs (`srv6_l3_service()`, `srv6_l2_service()`, `srv6_service_tlvs()`) including SRv6 SID Information Sub-TLVs (`Srv6SidInformation`), SRv6 Endpoint Behavior codepoints (`Srv6EndpointBehavior`, including Opaque 0xFFFF and unknown values), SRv6 SID Structure Sub-Sub-TLVs (`Srv6SidStructure`), and unknown Sub-TLV/Sub-Sub-TLV preservation. `ExtendedCommunity::evpn_esi_label()` decodes the EVPN ESI Label extended community and `Srv6SidInformation::reconstruct_sid_with_label()` reconstructs an SRv6 SID whose Argument is transposed into that field. The decoder and the shared attribute walker emit RFC 8669 §6 / RFC 9252 §7 findings: `BgpValidationWarning` gains `PrefixSidMissingLabelIndex` (`prefix_sid_missing_label_index`, attribute discard), `PrefixSidMalformedTlv` (`prefix_sid_malformed_tlv`, attribute discard), `PrefixSidTlvIgnoredForFamily` (`prefix_sid_tlv_ignored_for_family`), `PrefixSidDuplicateTlv` (`prefix_sid_duplicate_tlv`, first occurrence used), `PrefixSidMalformedSrv6ServiceTlv` (`prefix_sid_malformed_srv6_service_tlv`, treat-as-withdraw), `PrefixSidInvalidSidStructure` (`prefix_sid_invalid_sid_structure`), and `PrefixSidIgnoredSidWithArguments` (`prefix_sid_ignored_sid_with_arguments`). Exhaustive `BgpValidationWarning` matches and `BgpValidationWarning.ts` consumers need the new arms; the `validation_rules()` table grows to 49 entries.
* **OPEN capability and validation follow-up fixes**: OPEN capability values outside the modeled AFI/SAFI enums stay raw without `MalformedCapabilityValue` (`capability_raw_is_malformed` re-parses and treats `ParserError::Unsupported` as not malformed; BGP Role code 9 joins the malformed set, and Extended Next Hop rejects a non-zero high SAFI octet). `BgpValidationWarning` gains `RouteRefreshOrfMalformed` (`route_refresh_orf_malformed`; ROUTE-REFRESH ORF data that cannot be decoded, including zero ORF blocks or entries and RFC 5292 §2 Length/Minlen/Maxlen violations) and `FlowSpecRedirectToIpv6Ignored` (`flowspec_redirect_to_ipv6_ignored`, RFC 10085 §2.1 for the IPv6 redirect community); `BgpRouteRefreshMessage::orfs()` returns `Ok(None)` for non-zero subtypes, Notification validation checks the encapsulated RFC 8538 Hard-Reset NOTIFICATION, NHC next-hop matching covers VPN/CT/RFC 8950/EVPN next-hop lengths, BMP locally sourced routes are detected by the RFC 7854 L flag instead of an empty AS_PATH, BMP Statistics duplicate per-AFI/SAFI counters no longer double-count discrepancies and RFC 7854/8671 counter types 0-17 are classified (types 8/10 allowed for Loc-RIB); AIGP flag findings use the transitive bit and report one finding per attribute; EVPN Route Type 1 is per-ES only for Ethernet Tag ID MAX-ET and Route Type 4 rejects non-zero SRv6 transposition; Tunnel Encapsulation `PrefixSid::decode` reuses the RFC 8669 TLV decoders; header findings are prepended to UPDATE attribute warnings and the diagnostic iterator recovers them for OPEN/NOTIFICATION/KEEPALIVE/ROUTE-REFRESH records; `BgpUpdateMessage::aggregate_validation_action` does not escalate a sole malformed MP_UNREACH_NLRI.
* **BMP statistics, NHC, ORF and diagnostic fixes**: BMP locally sourced routes use the deprecated RFC 7854 §8.2 signature (L flag, O clear, zero-filled Peer Address) instead of the post-policy L flag; BMP Stat Type 7 is validated as a 64-bit Gauge; a single AS_PATH keeps multi-segment confederation segments on the borrowed iterator while a sole AS4_PATH has its confederation segments removed; `into_route_iter` rejects RIB_GENERIC families outside IPv4/IPv6 Unicast/Multicast and decodes RIB_GENERIC_ADDPATH attributes as ADD-PATH-enabled; decoder-specific failure warnings suppress the generic attribute error only for that specific warning (earlier SHOULD-level findings on other NLRI entries no longer hide `MalformedFlowSpecNlri` or `OptionalAttributeError`); the diagnostic iterator recovers header findings for `BGP4MP_ET`, short Zebra OPENs and only message-carrying subtypes, with a new `record_validation_warnings_with_raw`; ORF parsing accepts opaque blocks for unmodeled AFIs, reports `RouteRefreshOrfInvalidMaxLen` for a Minlen above the AFI maximum, and treats `Unsupported` AFI as not malformed; NHC link-local-only next hops mismatch global route next hops and cover 24/48-octet VPNv6 forms; ADD-PATH/Extended Next Hop capabilities validate every tuple before returning `Unsupported`; EVPN Route Type 1 with Ethernet Tag ID 0 is per-EVI; Classful Transport encoding rejects an AFI/prefix family mismatch; `FlowSpecRedirectToIpv6Ignored` anchors at attribute 25.
* **Additional validation and ElemRef fixes**: `FlowSpecRedirectToIpv6Ignored` is emitted for attribute 25 without requiring attribute 16 (IPv4 redirect community) to coexist; NHC link-local-only next-hop matching compares the link-local addresses and accepts matching 32/48-octet forms; `record_validation_warnings_with_raw` is re-exported from the crate root; borrowed `ElemRef` decodes RIB_GENERIC_ADDPATH entry attributes as ADD-PATH-enabled; ElemRef's AGGREGATOR scan matches the owned paths (first decodable 8-octet AGGREGATOR, malformed 6-octet values skipped).
* **NHC next-hop matching fixes**: NHC next-hop matching models the route next hop's global part as `Option` (absent for link-local-only forms) so a link-local-only NHC never matches a route that has a global address, an unspecified NHC never matches a link-local route, and 32-octet `fe80::/10 || link-local` route next hops are classified like their NHC counterparts.
* **Tunnel Encapsulation, ADD-PATH, BGPsec and BIER conformance fixes**: non-`AS_TRANS` `AGGREGATOR` suppresses `AS4_PATH` only when `AS4_AGGREGATOR` is also present (RFC 6793 §4.2.3; owned, borrowed and route projections); Flow-Spec NLRI decoding honors ADD-PATH (`FlowSpecNlri::path_id`, encoded by `encode_nlri` and required/forbidden by `add_path`); RIB entry encoding writes `MP_REACH_NLRI` in the abbreviated RFC 6396 §4.3.4 form (next hop length + next hop only); BGP UPDATE attribute parsing derives the route family from the first `MP_REACH_NLRI` or classic IPv4 NLRI so RFC 9012's single Tunnel Egress Endpoint rule runs on UPDATEs; a Flow-Spec next hop with an undefined width falls back to a raw attribute instead of being re-encoded as zero-length; an unrecognized ADD-PATH Send/Receive value is ignored as a raw capability rather than flagged `MalformedCapabilityValue` (RFC 7911 §4); an empty `MP_REACH_NLRI` does not count as reachable NLRI for the RFC 4271bis §8.4.3.2 escalation; two BGPsec Signature_Blocks with the same Algorithm Suite Identifier are malformed (RFC 8205 §3); `BgpValidationWarning` gains `BierMissingEncapsulationSubTlv` (RFC 9793 §4, `validation_rules()` now 110 entries), `FlowSpecNonRecommendedValueLength` gains `nlri_type` for diagnostic span anchoring, and the borrowed community iterator keeps its zero-allocation contract on Large Communities; the README/`src/lib.rs` RFC support list is updated.
* **FlowSpec ADD-PATH, RIB MP_REACH encoding and ElemRef parity fixes**: FlowSpec ADD-PATH path identifiers are counted by BGP4MP subtype checks (`MessageAs4Addpath` accepted, `MessageAs4` rejected) and by the public standalone FlowSpec encoder (`encode_flowspec_nlri_for_family` / `encode_flowspec_nlri_for_family_with_path`); RIB entry encoding abbreviates `MP_REACH_NLRI` only when it matches the outer prefix/path identifier and preserves full-form inner NLRI otherwise; `peek_update_family` keeps the classic-IPv4 fallback across a trailing length-overrun attribute; the borrowed ElemRef UPDATE path passes the tunnel family hint and keeps a raw Tunnel Encapsulation attribute in `unknown` like the owned path; a Raw non-empty `MP_REACH_NLRI` no longer triggers the missing-NLRI SessionReset escalation; a FlowSpec non-zero next-hop warning no longer suppresses an independent `MalformedFlowSpecNlri`; the inferred UPDATE family no longer moves classic D-PATH/Prefix-SID findings or duplicates them; standalone FlowSpec decode warnings report `nlri_type: "unknown"`.
* **BGP4MP subtype validation, RIB MP_REACH encoding and UPDATE family fixes**: BGP4MP record encoding rejects a framed entry subtype that disagrees with the embedded message subtype (closing FlowSpec ADD-PATH phantom withdrawals); `peek_update_family` keeps the classic fallback across a trailing overrun; RIB entry encoding abbreviates `MP_REACH_NLRI` only when the record family, outer prefix and path identifier prove equivalence (preserving full-form empty/other-SAFI/inner-path-id values and making the crate's own `MrtRibEncoder` emit abbreviated ADD-PATH entries); a Raw `MP_REACH_NLRI` counts as reachable only when bytes follow its next-hop/reserved header; classic Prefix-SID validation still runs once when a framed MP_REACH is undecodable; borrowed ElemRef UPDATE attributes use the UPDATE-level family hint (classic and MP elements agree); FlowSpec ADD-PATH is counted in BGP4MP subtype checks and the standalone FlowSpec encoder writes its `path_id`; standalone FlowSpec warnings report `nlri_type: "unknown"`.
* **Validation rules carry static RFC metadata**: `BgpValidationWarning::rule()` returns a static `ValidationRule` (`code`, `rfc_refs` with RFC, section, requirement level and speaker side, and `action` metadata), and `error::validation_rules()` lists all 42 rules; `code()` now reads the rule table and the locked code/action test also asserts unique codes, non-empty RFC references and action agreement with `action()`.
* **RFC 9012 Tunnel Encapsulation attribute gaps closed**: unknown tunnel types and sub-TLV types are preserved verbatim (`TunnelType::Unknown(u16)`, `SubTlvType::Unknown(u8)`) and re-encode byte-identically, including the 2-octet length form for sub-TLV types >= 128; unknown codes no longer collapse to `Reserved = 0`. The decoder and accessors now decode RFC 9012 §3.1 Tunnel Egress Endpoint values (Reserved + Address Family + IPv4/IPv6/next-hop), the 8-octet §3.4.2 Color Extended Community (0x030b + Flags + Color), §3.2.1 VXLAN flags/VN-ID/MAC, §3.2.4/§3.2.5 GRE keys, §3.3.2 UDP destination port, §3.4.1 Protocol Type, §3.5 Embedded Label Handling, §3.6 MPLS label stacks, §3.7 Prefix-SID (Label-Index and Originator SRGB), §3.3.1 DS field, and §4.2 effective MAC precedence against the EVPN Router's MAC Extended Community (`ExtendedCommunity::router_mac`). The §13 validation rules emit findings during attribute decoding: malformed Tunnel Egress Endpoint sub-TLVs (length/Address Family mismatch, or a listed AFI/SAFI TLV without exactly one endpoint) remove the TLV, malformed sub-TLV values are reported and treated as unrecognized, meaningless-for-tunnel-type sub-TLVs and duplicate single-occurrence sub-TLVs are reported, and attributes with no valid TLVs or trailing framing report treat-as-withdraw. `BgpValidationWarning` gains `TunnelEncapMalformedAttribute` (`tunnel_encap_malformed_attribute`, treat-as-withdraw), `TunnelEncapMalformedTlv` (`tunnel_encap_malformed_tlv`, treat-as-withdraw), `TunnelEncapNoValidTlvs` (`tunnel_encap_no_valid_tlvs`, treat-as-withdraw), `TunnelEncapMalformedEgressEndpoint` (`tunnel_encap_malformed_egress_endpoint`), `TunnelEncapMalformedSubTlv` (`tunnel_encap_malformed_sub_tlv`), `TunnelEncapDuplicateSubTlv` (`tunnel_encap_duplicate_sub_tlv`), and `TunnelEncapDisregardedSubTlv` (`tunnel_encap_disregarded_sub_tlv`); exhaustive `BgpValidationWarning` matches and `BgpValidationWarning.ts` consumers need the new arms. Breaking: `TunnelType` and `SubTlvType` no longer derive `FromPrimitive`/`IntoPrimitive` (use `From<u16>`/`From<TunnelType> for u16` and `From<u8>`/`From<SubTlvType> for u8`), and `get_color()`/`get_tunnel_egress_endpoint()` now require the RFC 9012 8-octet Color and 6/10/22-octet endpoint layouts instead of the pre-RFC 9012 4- and 4/16-octet forms.
* **RFC 8955 / RFC 8956 Flow-Spec NLRI wire decode**: MP_REACH_NLRI and MP_UNREACH_NLRI for SAFI 133/134 now decode through the shared MP NLRI path into `Nlri::flowspec_nlris` using the existing Flow-Spec model decoder instead of falling through to the IP-prefix parser. Multiple length-prefixed entries are supported; SAFI 134 carries the 8-octet Route Distinguisher (`FlowSpecNlri::route_distinguisher`, included in the length, re-encoded); AFI 2 decodes IPv6 type 1/2 prefix components as `length + offset + pattern` with the 0/0 match-all form and the `offset < length < 129` MUST, ignoring padding bits; component order, duplicate types, unknown component types, and MUST-level component encodings (single-octet DSCP and Fragment, 1-/2-octet TCP Flags) are malformed. `BgpValidationWarning` gains `FlowSpecNextHopLengthNonZero` (`flowspec_next_hop_length_nonzero`, `AfiSafiDisable`; RFC 8955 §4 next-hop length MUST be 0), `MalformedFlowSpecNlri` (`malformed_flow_spec_nlri`, `AfiSafiDisable`; RFC 8955 §4.2/§10, RFC 8956 §3.1, RFC 7606 §7.11) and `FlowSpecNonRecommendedValueLength` (`flowspec_non_recommended_value_length`, `None`; the RFC 8955 §4.2.2 and RFC 8956 §3.3-§3.7 SHOULD value lengths). Reserved numeric/bitmask operator bits, the first operator AND bit, IPv6 fragment reserved bits and DSCP upper bits are ignored on decoding; `ParserError` gains `MalformedFlowSpecNlri`. `FlowSpecNlri` gains a `route_distinguisher` field (downstream struct literals and exhaustive `BgpValidationWarning` matches need the new field/arms; `BgpValidationWarning.ts` regenerated), and `parse_flowspec_nlri_for_family` is added next to `parse_flowspec_nlri`.
* **OPEN version and BGP identifier validation warnings**: `BgpValidationWarning` gains `OpenUnsupportedVersion { version }` (`open_unsupported_version`) and `OpenBgpIdentifierZero` (`open_bgp_identifier_zero`), both `SessionReset`, for OPEN Version values other than 4 (RFC 4271 §4.2 / §6.2) and a zero BGP Identifier (RFC 4271 §6.2; RFC 6286 §2.2 relaxes the identifier to any non-zero 4-octet value); diagnostic spans point at `bgp.open.version` and `bgp.open.bgp_identifier`. Exhaustive `BgpValidationWarning` matches and `BgpValidationWarning.ts` consumers need the two new arms ([#440](https://github.com/bgpkit/bgpkit-parser/pull/440) by @digizeph).
* **Inconsistent MP_REACH_NLRI next-hop lengths are a session reset**: a Length of Next Hop Address field that matches no defined next-hop encoding (anything besides 0, 4, 16, 24, 32, 48, and the 12-octet VPN-IPv4 next hop for <1/128> and <1/129>) now emits `BgpValidationWarning::MpReachNextHopLengthMismatch` (`mp_reach_next_hop_length_mismatch`, `SessionReset`) instead of `OptionalAttributeError` with `AfiSafiDisable`: the next-hop field precedes the NLRI, so the NLRI can no longer be located and RFC 4271bis §8.4.5.1 requires the session reset approach. The attribute stays raw and the rest of the record parses as before; exhaustive `BgpValidationWarning` matches and `BgpValidationWarning.ts` consumers need the new arm, and `ParserError` gains a `#[non_exhaustive]` variant ([#435](https://github.com/bgpkit/bgpkit-parser/pull/435) by @digizeph).
* **RFC 4271bis high-priority validation gaps closed**: `BgpValidationWarning` gains `OpenHoldTimeUnacceptable { hold_time }` (`open_hold_time_unacceptable`, `SessionReset`) for OPEN Hold Time values 1 and 2 (RFC 4271 §4.2 / §6.2; RFC 4271bis §5.2 / §8.3), with a `bgp.open.hold_time` diagnostic span. Unknown and reserved (type 0) attributes with the Optional bit clear now emit `UnrecognizedWellKnownAttribute` (`TreatAsWithdraw`; RFC 4271 §6.3, RFC 7606 §3(e), RFC 4271bis §8.4.4). `AS4_AGGREGATOR` must be 8 octets (RFC 6793 §6); non-8-octet values stay as lossless `AttributeValue::Raw` with an `OptionalAttributeError` (`AttributeDiscard`) and no aggregator projection. Exhaustive `BgpValidationWarning` matches and `BgpValidationWarning.ts` consumers need the new arm; a malformed `AS4_AGGREGATOR` no longer decodes to a typed `As4Aggregator` ([#431](https://github.com/bgpkit/bgpkit-parser/pull/431) by @digizeph).

### Changed

* **Parser panic lints, property tests and CI quality gates**: non-test `src/parser` code now denies `clippy::unwrap_used`, `clippy::expect_used` and `clippy::panic`; `tests/proptest_decoders.rs` adds arbitrary-input no-panic and attribute round-trip property tests; CI adds a weekly fuzz workflow with pull-request fixture replay, a `cargo-semver-checks` SemVer job, branch coverage, and a blocking Codecov patch status (80%) with the coverage ignore list cut to `src/bin`, `src/lib.rs` and `src/models/err.rs` ([#444](https://github.com/bgpkit/bgpkit-parser/pull/444) by @digizeph).
* **Route iterator decodes through the shared BGP parsers**: `into_route_iter` and `into_fallible_route_iter` now use the same BGP message framing (`read_bgp_message_header`), UPDATE body split (`split_bgp_update_sections`) and attribute-section walker (`parse_attributes_with`, through the route-only `parse_route_attributes` type mask) as the element iterators; the private route attribute decoder and its validation state are removed. A malformed classic NLRI section now yields no prefixes for that section, as on the element path, instead of failing the record ([#442](https://github.com/bgpkit/bgpkit-parser/pull/442) by @digizeph).
* **Internal parser cleanup (no behavior change)**: `frame::rib_afi_safi` is the single AFI/SAFI/ADD-PATH table for the eight `TABLE_DUMP_V2` RIB subtypes (used by `rib_flags`, the RIB decoder, the route iterator and the `TABLE_DUMP_V2` dispatcher) and `frame::bgp4mp_asn_len` the single BGP4MP ASN-width table for encoding; the update iterators drop their unused `elementor` field ([#436](https://github.com/bgpkit/bgpkit-parser/pull/436) by @digizeph).
* **Session and speaker-side helpers removed from the parser** (breaking): `BmpSession` and `parse_bmp_msg_with_session` are removed; callers pass ADD-PATH explicitly with `parse_bmp_msg_with_add_path(data, add_path)` (and `parse_bmp_msg` still defaults to `false`). `models::role` and `validate_role_pairs` are removed; `models::BgpRole` is now the `models::capabilities::BgpRole` type re-exported at the same path with `From<BgpRole> for u8` (its `TryFrom<u8>` error is `ParserError`). MPLS peer-negotiated label limits are removed: `LabeledNlriConfig::peer_max_labels`, `LabeledNlriConfigError::InvalidPeerMaxLabels`, `LabeledNlriEncodeError::LabelCountExceedsPeerLimit`, and `ParserError::PeerMaxLabelsExceeded` are gone; `LabeledNlriConfig::try_new` and `encode_labeled_prefix` drop the `peer_max_labels` argument; `AddPathNotNegotiated` is renamed to `AddPathDisabled`, and `MissingPathId` is added for `add_path = true` with no path identifier. `AttributeValue::LocalPreference` is now classified as well-known discretionary (RFC 4271 §5.1.5). `Bgp4MpMessage::encode` rejects mixed peer/local IP address families instead of writing corrupt bytes. `MrtUpdatesEncoder` documents its placeholder local ASN/IP defaults and adds `with_local_asn` / `with_local_ip` ([#429](https://github.com/bgpkit/bgpkit-parser/pull/429) by @digizeph).

### Fixed

* **Truncated TABLE_DUMP_V2 RIB entry lists fail the record instead of silently stopping**: when the declared entry count runs past the record body, an entry's header or attribute payload is cut short, or its attribute block starts a header the attribute walker cannot frame, parsing now returns `ParserError::TruncatedMsg` on every path (owned record parse, borrowed `next_record_elems`, `into_route_iter`); default iterators skip the record and fallible iterators return the error instead of yielding the entries that happened to fit ([#442](https://github.com/bgpkit/bgpkit-parser/pull/442) by @digizeph).
* **OPEN optional parameters framing is enforced**: `parse_bgp_open_message` now enforces the non-extended Opt Parm Len as the exact length of the Optional Parameters field (a mismatch returns `ParserError::ParseError` instead of parsing bytes beyond the field) and rejects a 1-byte tail in the optional-parameter and capability TLV loops instead of dropping it; RFC 9072 extended framing is unchanged ([#440](https://github.com/bgpkit/bgpkit-parser/pull/440) by @digizeph).
* **KEEPALIVE messages longer than 19 octets are rejected**: `parse_bgp_message` and the route iterator shared the `length > 4096` check with OPEN and then discarded the KEEPALIVE body, so a KEEPALIVE of 20 to 4096 octets parsed as an empty one. RFC 4271 §4.4 defines KEEPALIVE as the 19-octet header alone, and RFC 8654 keeps it out of extended messages, so a KEEPALIVE whose header length is not 19 now returns `ParserError::ParseError` from both parsers ([#437](https://github.com/bgpkit/bgpkit-parser/issues/437) reported by @archidoge0, [#439](https://github.com/bgpkit/bgpkit-parser/pull/439) by @digizeph).
* **Extended-timestamp MRT headers are read for every `_ET` entry type**: `frame_common_header_captured` only consumed the 4-octet Microsecond Timestamp for `BGP4MP_ET`, so `ISIS_ET` and `OSPFv3_ET` records left the timestamp at the start of the record body. All three ET types now use the extended header and store the body length excluding the timestamp ([#432](https://github.com/bgpkit/bgpkit-parser/issues/432)).
* **`PeerIndexTable::add_peer` no longer aliases peer IDs after shared-IP entries**: the next peer ID came from `peer_ip_id_map.len()`, which collapses peers sharing an IP (for example `0.0.0.0` in a parsed `PEER_INDEX_TABLE`), so adding a peer overwrote an existing `id_peer_map` entry. The next index now follows the highest allocated ID, and `PeerIndexTable::encode` rejects peer IDs that are not contiguous from 0 instead of renumbering them ([#432](https://github.com/bgpkit/bgpkit-parser/issues/432)).
* **ADD-PATH RIB and BGP4MP encoding rejects inconsistent path identifiers**: `RibAfiEntries::encode` now returns `EncodingError` when an ADD-PATH subtype entry has no path identifier or a non-ADD-PATH entry carries one, instead of emitting a record missing the 4-octet `Path Identifier`; `Bgp4MpMessage::encode` rejects an update that mixes routes with and without path identifiers under either subtype, including routes without path identifier fields (BGP-LS and FlowSpec), and `MrtRecord::try_from(&BmpMessage)` now returns an error for a mixed update instead of choosing an ADD-PATH subtype ([#432](https://github.com/bgpkit/bgpkit-parser/issues/432)).
* **BMP version 4 Peer Up TLVs preserved**: version 4 Peer Up TLVs are now kept verbatim in `PeerUpNotification::raw_tlvs` (`serde(default)` keeps older serialized payloads deserializable) instead of being parsed and dropped. Serialized version 3 Peer Up JSON now includes an empty `raw_tlvs` field, and downstream struct literals need the new field ([#430](https://github.com/bgpkit/bgpkit-parser/pull/430) by @digizeph).
* **Address and prefix errors are classified, not I/O failures**: `ReadUtils::read_address` now returns `Result<IpAddr, ParserError>` (`TruncatedMsg` instead of `io::Error`), and invalid prefix masks return `ParserError::InvalidPrefix`, which the record iterator skips (with core-dump logging) instead of stopping the stream ([#430](https://github.com/bgpkit/bgpkit-parser/pull/430) by @digizeph).

### Dependencies

* **Updated `oneio` dependency from 0.28 to 0.28.2** ([#434](https://github.com/bgpkit/bgpkit-parser/pull/434) by @digizeph): fixes multi-stream decompression in concatenated gzip, bzip2, xz and async zstd inputs (for example RouteViews `pbzip2` dumps made of many 900,000-byte bzip2 streams), where only the first member was read, and brings oneio's quick-xml, sha2 and hmac dependency updates.

## v0.26.0 - 2026-12-23

### Added

* **RFC 7606 zero-length attribute and typed attribute flag validation**: zero-length attributes other than `AS_PATH` and unrecognized, reserved or development codepoints now raise `AttributeLengthError` (RFC 7606 §4 requires zero-length attributes to be treated as malformed unless the attribute is defined to allow them; `AS4_PATH` shorter than 6 octets stays malformed per RFC 6793 §6). Attribute flag checks now cover AIGP, BGP-LS and BGPSEC_PATH as optional non-transitive, and PMSI_TUNNEL, TUNNEL_ENCAPSULATION, PE_DISTINGUISHER_LABELS, SFP_ATTRIBUTE, BFD_DISCRIMINATOR, BGP_PREFIX_SID, BIER and ATTR_SET as optional transitive; BGPSEC_PATH is corrected to optional non-transitive (RFC 8205 §3), and an AIGP attribute with the transitive bit set resolves to `AttributeDiscard` (RFC 7311 §3.2) instead of the generic flags-error action ([#426](https://github.com/bgpkit/bgpkit-parser/pull/426) by @digizeph).
* **RFC conformance validation warnings for OPEN, MP_REACH and validation aggregation**: `BgpValidationWarning` gains `OpenMyAsZero` (RFC 7607 §2: OPEN My AS 0 or a 4-octet AS capability value of 0), `MultipleAddPathCapabilities` (RFC 7911 §4), `DuplicateRoleCapability` and `ConflictingRoleCapabilities` (RFC 9234 §4.1/§4.2), `NextHopWithOnlyMpReach` (RFC 4760 §3), and `InvalidMpReachNextHop` and `VpnNextHopNonZeroRd` (RFC 8950 §3). `Attributes::aggregate_validation_action()` folds all findings on an UPDATE to the strongest receiver action (RFC 7606 §3(h)), `BgpOpenMessage::validation_warnings()` surfaces OPEN findings through the diagnostic iterator, and `examples/demo.rs` adds an offline walkthrough ([#428](https://github.com/bgpkit/bgpkit-parser/pull/428) by @digizeph).
* **Typed FlowSpec extended communities for the remaining RFC 8955 actions**: 0x800c traffic-rate-packets now decodes to `ExtendedCommunity::FlowSpecTrafficRatePackets(FlowSpecTrafficRatePackets { as_number, rate_packets_per_sec })`, and the 0x8108 (IPv4) and 0x8208 (4-octet AS) rt-redirect forms decode to `FlowSpecRedirectIpv4(Ipv4AddrExtCommunity)` and `FlowSpecRedirectFourOctetAs(FourOctetAsExtCommunity)` instead of `Raw`. Negative rates follow the 0x8006 rule (zero on decode, rejected on encode). Display and serde for these three forms change; downstream exhaustive matches on `ExtendedCommunity` need the three new arms ([#423](https://github.com/bgpkit/bgpkit-parser/pull/423) by @digizeph).
* **RFC 7606 / RFC 7607 / RFC 9774 validation warning codes, error actions, and AS_PATH/NLRI checks**: `BgpValidationWarning` gains `code() -> &'static str` (stable snake_case identifiers) and `action() -> ValidationAction` (`SessionReset`, `AfiSafiDisable`, `TreatAsWithdraw`, `AttributeDiscard`, `None`). Adds five receive-side warnings (`AsPathContainsAs0`, `As4PathContainsAs0`, `AggregatorContainsAs0`, `AsPathContainsAsSet`, `AsPathContainsConfedSet`) and four sender-side conformance warnings with `ValidationAction::None` (`MpAttributeNotFirst`, `MultipleNlriCarriers`, `ReservedAttributeFlags`, `TrailingBitsNonZero`) while keeping parsing permissive and lossless. Updates `examples/treat_as_withdrawal.rs` to consume `action()` directly ([#420](https://github.com/bgpkit/bgpkit-parser/pull/420) by @jd9091).
* **BGP Next Hop-Dependent Characteristics (NHC) attribute support** ([RFC 10093](https://datatracker.ietf.org/doc/html/rfc10093)): path attribute type 39 now parses into `AttributeValue::Nhc(NhcAttribute)` and re-encodes byte-identically instead of falling into the `Unknown` catch-all. The header keeps `afi`, `safi` and `next_hop` as carried; characteristic code 3 (BGPID) decodes to `NhcCharacteristic::BgpId { bgp_identifier, asn }`, all other codes stay `NhcCharacteristic::Unknown { code, value }`. Malformed values fall back to raw retention with an `OptionalAttributeError` finding (RFC 7606 attribute discard, per RFC 10093 §2.4), and the encoder refuses values it cannot represent. A decoded NHC is no longer listed in `BgpElem::unknown`; downstream exhaustive matches on `AttributeValue` and `AttrType` need a new arm ([#409](https://github.com/bgpkit/bgpkit-parser/pull/409) by @digizeph).
* **Send Hold Timer Expired NOTIFICATION error**: BGP NOTIFICATION error code 8 ([RFC 9687](https://datatracker.ietf.org/doc/html/rfc9687)) now decodes to `BgpError::SendHoldTimerExpired(u8)` instead of `BgpError::Unknown(8, subcode)`. Downstream exhaustive matches on `BgpError` need a new arm ([#411](https://github.com/bgpkit/bgpkit-parser/pull/411) by @digizeph).
* **Flow Specification Redirect-to-IP extended communities** ([RFC 10085](https://datatracker.ietf.org/doc/html/rfc10085)): transitive IPv4-address-specific extended communities with subtype 0x0c now parse into `ExtendedCommunity::FlowSpecRedirectToIpv4(FlowSpecRedirectToIpv4 { target, copy })` and re-encode to the same eight octets (`community_type()` stays `TransitiveIpv4Addr`); the reserved Local Administrator bits are ignored on receipt and written as zero. The IPv6 form (attribute 25, type 0x000c) is decoded by the new `Ipv6AddrExtCommunity::flowspec_redirect_to_ipv6()` accessor, returning the target address and the C bit. Display and serde of the IPv4 subtype change; downstream exhaustive matches on `ExtendedCommunity` need a new arm ([#412](https://github.com/bgpkit/bgpkit-parser/pull/412) by @digizeph).

### Changed

* **`chrono` replaced by `jiff` for timestamp parsing**: the `parser` feature now depends on [`jiff`](https://crates.io/crates/jiff) 1.x (no default features) instead of `chrono`. No public type carried a `chrono` value; the implicit `chrono` Cargo feature is gone. The `cli` feature now requires `env_logger` 0.11.12 or later, the first release on jiff 1.x, so CLI builds compile a single jiff. Two edge cases of the `ts_start`/`ts_end` filters change. Numeric timestamps must lie within jiff's range (`-377705023201..=253402207200`, roughly years -9999 to 9999, previously about ±262,000 years), so a millisecond timestamp such as `1637437798000` is now a `FilterError` (and aborts the CLI when passed to `-t`/`-T`) instead of being read as seconds. Datetime strings accept jiff's RFC 9557 superset of RFC 3339, so forms such as `2021-11-20T19:49Z`, `+00` offsets, `20211120T194958Z` and a trailing `[UTC]` annotation now parse; every value accepted before yields the same timestamp ([#427](https://github.com/bgpkit/bgpkit-parser/pull/427) by @ties).
* **Updated `itertools` requirement from 0.15 to 0.16** ([#424](https://github.com/bgpkit/bgpkit-parser/pull/424) by @dependabot[bot]).


### Fixed

* **FlowSpec traffic-action and traffic-marking reserved octets**: RFC 8955 sections 7.3 and 7.5 define the leading octets of the 6-octet value as reserved (written as zero on encode, ignored on receipt); the parser kept and the encoder copied `as_number` into them. Decode now yields `as_number = 0` and encode writes zero; the public `as_number` fields remain for API compatibility ([#423](https://github.com/bgpkit/bgpkit-parser/pull/423) by @digizeph).
* **A truncated attribute section is not an End-of-RIB marker**: an UPDATE whose first attribute
  declared a length longer than the remaining attribute data left no attributes and no validation
  warning, so `is_end_of_rib()` matched the empty-attributes IPv4 branch. The parser now records
  the attribute parse error and `is_end_of_rib()` requires a warning-free UPDATE
  ([#406](https://github.com/bgpkit/bgpkit-parser/pull/406) by @varunswaika).
* **A truncated attribute header is not an End-of-RIB marker**: an attribute section of one or two
  bytes ends before a complete attribute header; the parser dropped those bytes without a warning
  and still classified the UPDATE as End-of-RIB. A short trailing fragment now records a
  `MalformedAttributeList` warning
  ([#407](https://github.com/bgpkit/bgpkit-parser/pull/407) by @digizeph).
* **BMPv3 TLV framing drops a trailing zero-length TLV**: the Initiation loop stopped while four
  octets remained, so a final empty TLV was lost, and a declared value that ran past the message
  returned the TLVs read so far with the trailer dropped. The loop now parses while at least four
  octets remain, keeps empty TLVs, and rejects a value that overruns the message
  ([#410](https://github.com/bgpkit/bgpkit-parser/pull/410) by @digizeph).
* **Route Mirroring accepts a BGP Message TLV that is not last**: RFC 7854 section 4.7 requires
  the BGP Message TLV to occur last in the TLV list. A TLV following it is now a framing error
  ([#410](https://github.com/bgpkit/bgpkit-parser/pull/410) by @digizeph).
* **Peer Up and Peer Down RFC 7854 checks**: Peer Up consumes the full 16-octet Local Address for
  Link-State and L2VPN, warns on non-zero IPv4 padding or a non-OPEN message in either OPEN field,
  and Peer Down rejects the reserved reason 0 and trailing octets after reasons 4 and 5
  ([#410](https://github.com/bgpkit/bgpkit-parser/pull/410) by @digizeph).
* **SAFI 4 withdrawals encode as labeled withdrawals instead of End-of-RIB**: `encode_nlri()`
  emitted only the 3-byte AFI/SAFI header for `MP_UNREACH_NLRI` with SAFI 4 because the withdrawal
  branch iterated `nlri.labeled_prefixes`, which is `None` for withdrawals. It now encodes
  `nlri.prefixes` through `encode_labeled_withdrawal()` with the same ADD-PATH consistency check
  as unicast withdrawals, and `has_path_id()` also checks `nlri.prefixes`
  ([#413](https://github.com/bgpkit/bgpkit-parser/pull/413) by @jd9091).
* **FlowSpec extended communities use RFC 8955 type 0x80 and the right DSCP offset**:
  traffic-rate (0x8006), traffic-action (0x8007), 2-octet AS redirect (0x8008) and
  traffic-marking (0x8009) now parse and encode with extended community type 0x80 instead of
  0x40, which decodes as `NonTransitiveTwoOctetAs`; traffic-marking reads and writes its 6-bit
  DSCP from the last octet (byte 7) rather than byte 4 and masks it to 6 bits
  ([#414](https://github.com/bgpkit/bgpkit-parser/pull/414) by @jd9091).
* **An element takes the MP_REACH_NLRI next hop when the record carries one**: RFC 4760 section 3
  defines the MP_REACH_NLRI next hop for the destinations in that attribute and ignores a NEXT_HOP
  attribute carried alongside. Element conversion preferred NEXT_HOP for the whole record, so an
  IPv6 route carrying both reported the IPv4 NEXT_HOP address and lost the MP_REACH next hop on
  round trip. Classic IPv4 NLRI keeps NEXT_HOP and MP_REACH_NLRI prefixes use the attribute's own
  next hop, each falling back to the other when absent, on both the owned and borrowed paths
  ([#418](https://github.com/bgpkit/bgpkit-parser/pull/418) by @digizeph).
* **SAFI 4 withdrawals reject a non-empty `labeled_prefixes`**: `encode_nlri()` encoded withdrawals
  from `prefixes` only and ignored `labeled_prefixes`, so a manually constructed `Nlri` carrying
  only labeled prefixes encoded as the 3-byte End-of-RIB header and dropped them. Encoding now
  returns `EncodingError::unencodable` for that value
  ([#419](https://github.com/bgpkit/bgpkit-parser/pull/419) by @digizeph).
* **PE Distinguisher Labels action and MP trailing-bits warning span**:
  `attribute_error_action()` mapped `AttrType::PE_DISTINGUISHER_LABELS` to attribute discard
  although RFC 6514 section 8 treats a malformed PE Distinguisher Labels attribute as withdrawn;
  it now returns `ValidationAction::TreatAsWithdraw`. `BgpValidationWarning::TrailingBitsNonZero`
  now carries `attr_occurrence` (raw-fallback MP attributes count as an occurrence) and emits one
  warning per affected MP attribute, so a duplicate `MP_REACH_NLRI` or `MP_UNREACH_NLRI` anchors
  the warning to the attribute that carried the offending prefixes instead of the last duplicate
  ([#421](https://github.com/bgpkit/bgpkit-parser/pull/421) by @digizeph).
* **Negative FlowSpec traffic-rate values decode as zero**: RFC 8955 section 7.1 forbids
  a negative traffic-rate and requires a receiver to treat a negative value as zero; the
  0x8006 decoder kept the negative `f32` and the encoder wrote caller-supplied negative values
  verbatim. Decode now clamps to `0.0` (also normalizing `-0.0`), encode rejects a negative
  rate with `EncodingError::Unencodable`, and the 0x8007 (section 7.3) and 0x8009 (section 7.5)
  comment references are corrected
  ([#422](https://github.com/bgpkit/bgpkit-parser/pull/422) by @digizeph).

## v0.25.2 - 2026-12-15

### Fixed

* The borrowed element view (`next_record_elems`, `count_elems`, and the CLI element count) now
  reports the same truncation. It frames the BGP message itself, so it clamped the declared length
  in silence while `into_elem_iter` warned, and an UPDATE cut short in its trailing NLRI lost
  prefixes with no trace. The warning is emitted once, when the record is served, so a record that
  falls back to the owned parser is not reported twice.
* The RIS Live JSON projection now applies the same RFC 4271 §4.3 rule as the wire path: an IPv4
  `withdrawals` entry whose network is in `announcements` with an IPv4 next hop yields only its
  announcement, matching `parse_ris_live_message_raw`. The match is on the network, since the JSON
  carries no path identifier, and it is limited to what the rule is written for: an IPv6 prefix, or
  an IPv4 prefix with an IPv6 next hop, exists only in `MP_REACH_NLRI` / `MP_UNREACH_NLRI` and keeps
  both elements, as it does on every wire path.
* **Element-to-MRT encoding keeps prefixes when the next hop is absent**: a reachable
  `MP_REACH_NLRI` wrote the reserved octet without the Next Hop Length octet that precedes it when
  the element had no next hop, so the decoder read the reserved byte as the length and dropped every
  prefix in the record ([#393](https://github.com/bgpkit/bgpkit-parser/pull/393)).
* **`ATOMIC_AGGREGATE` survives element-to-MRT conversion**: `BgpElem.atomic` was parsed but never
  encoded, so re-encoding an UPDATE silently dropped the flag
  ([#394](https://github.com/bgpkit/bgpkit-parser/pull/394)).
* **Attributes longer than 255 octets use the extended-length form**: `Attribute::from` derived the
  flags from the attribute type alone, so 64 or more communities, 13 or more IPv6 address-specific
  extended communities, or 64 or more ASNs failed to encode instead of setting the EXTENDED flag.
  The encoder now sizes the body and sets the flag when it exceeds one octet
  ([#395](https://github.com/bgpkit/bgpkit-parser/pull/395)).
* **`NEXT_HOP` is written only for an IPv4 prefix and an IPv4 next hop**: a hand-built IPv6 element
  carrying the default IPv4 next hop emitted a NEXT_HOP that an IPv6 reader must treat as malformed
  ([#395](https://github.com/bgpkit/bgpkit-parser/pull/395)).
* **A malformed NLRI is not an End-of-RIB marker**: an UPDATE whose withdrawn or announced NLRI
  failed to parse could leave both prefix lists empty and report `is_end_of_rib() == true`. The
  check now returns false when the message carries a `MalformedNlri` warning.
* **BMP to MRT conversion widens a long AS_PATH**: a two-octet-ASN BMP session can carry an AS_PATH
  that fits the one-octet attribute length. Converting to the four-octet MRT form can grow it past
  255 octets, so the conversion now sets the EXTENDED length flag on the widened attribute before
  encoding.
* **RIB export uses the peer BGP ID from the element**: `MrtRibEncoder` derived the peer table's BGP
  ID from the peer IP and ignored `BgpElem.peer_bgp_id`. It now uses the supplied ID when present,
  and keeps the old fallback when it is absent.
* **RIB element `size_hint` no longer promises an element that will be skipped**: an entry whose
  peer index is missing from the peer table is skipped, so the iterator now reports the number of
  remaining entries whose peer exists as the minimum, and keeps the raw entry count as the upper
  bound.
* **Fast element scan reports an invalid BGP marker**: `next_record_elems` and `count_elems` did
  not check the marker, so a message the regular paths report as malformed passed silently. Both
  now report the same warning once per served record.
* **TABLE_DUMP_V2 RIB export keeps ADD-PATH routes distinct**: `MrtRibEncoder` keyed entries by peer
  index alone, so two path identifiers for the same peer and prefix overwrote each other; a prefix
  mixing entries with and without identifiers also produced a record the reader could not parse.
  Entries are now keyed by peer index and path identifier, and a mixed prefix is rejected before
  the peer table changes.
* **Element-to-MRT UPDATE export supports ADD-PATH**: `MrtUpdatesEncoder` always wrote the
  `MessageAs4` subtype, so an element carrying a path identifier failed the subtype consistency
  check instead of exporting. The encoder now selects `MessageAs4Addpath` for those elements.
* **Type 25 communities are visible through `Attributes::iter_communities`**: IPv6 address-specific
  extended communities reached the element paths but were skipped by the attribute iterator, and
  the attribute type had no category, so a synthesized attribute carried PARTIAL. The iterator now
  yields `MetaCommunity::Ipv6Extended` and the type is optional transitive (RFC 5701 §2).
* **`count_elems` refuses after direct record consumption**: `BgpkitParser::next_record` and the
  record iterator did not mark the element view advanced, so a later `count_elems` returned only
  the remaining records. Both paths now set the flag.

### Contributors

* @mhmtkcn

## v0.25.1 - 2026-12-10

A patch release. Every change below fixes decoding, encoding, or reporting behaviour; no public
item is removed. BGP-LS NLRIs a conforming peer sends now parse instead of being held raw, and an
element-to-attribute round trip no longer emits a NEXT_HOP a conforming reader must reject.

### Fixed

* **MRT element encoding**: an element whose next hop is IPv6 no longer emits a NEXT_HOP attribute.
  NEXT_HOP is a 4-octet IPv4 address (RFC 4271 §4.3), so the encoder was writing a 16-octet
  attribute that a conforming reader must treat as malformed (RFC 7606 §7.3); bgpkit-parser then read
  the first four octets back as an IPv4 address, so 2001:418:0:5000::106 round-tripped as
  32.1.4.24. IPv6 next hops remain in MP_REACH_NLRI, which the encoder already writes, and IPv4
  next hops are unchanged.
* **Element output change**: a prefix an UPDATE lists in both WITHDRAWN ROUTES and NLRI now yields
  only its announcement. RFC 4271 §4.3 has a receiver treat such a message as though the withdrawn
  list did not contain the prefix; the element, route and borrowed-element paths emitted the
  announcement and then the withdrawal, so replaying them in order left the route withdrawn.
  `BgpUpdateMessage` still carries both lists as sent, and prefixes carried in `MP_REACH_NLRI` /
  `MP_UNREACH_NLRI` are unaffected.
* A BGP message whose header declares more octets than the buffer holds is now logged. It is still
  parsed as far as it goes, but the length-mismatch warning compared the already clamped length and
  so stayed silent while an UPDATE lost its last prefixes. The element and route iterators share
  the check.
* **BGP-LS NLRI wire format (RFC 9552)**: Node, Link, IPv4 Topology Prefix, and IPv6 Topology
  Prefix NLRIs now parse and encode the mandatory Local/Remote Node Descriptors TLV containers
  (types 256/257) and the Link/Prefix Descriptor TLV sequences. Previously the Local Node
  Descriptor type was read as a length, so conforming NLRIs were rejected and the MP_REACH
  attribute was retained raw; the encoder emitted zero-length NLRI placeholders. IPv4/IPv6 prefix
  family now comes from the NLRI type, not the prefix length. A complete RFC 2545 IPv6 next hop is
  preserved (both addresses, 32 octets) instead of being reduced to the global half, and repeated
  interface/neighbor address descriptors (259-262) are retained and re-encoded. The encoder rejects
  duplicate singleton descriptors, typed/raw TLV collisions, invalid MT-ID multiplicity,
  protocol-invalid IGP Router-ID shapes, and IP Reachability prefixes whose trailing bits after the
  prefix length are non-zero (RFC 9552 §5.2.3.2), matching the decoder, which raw-retains the MP
  attribute. An empty MP_REACH is preserved for analysis and byte-exact round-trip; it is not a
  route announcement (RFC 7606 §5.2). End-of-RIB remains an empty MP_UNREACH. Unsupported NLRI
  types, SAFI 72, and ADD-PATH are retained raw rather than normalized into a misleading typed
  object, and Protocol-IDs outside 1-6, including BGP-EPE (RFC 9086), RSVP-TE, and SR Policy
  (RFC 9857), preserve the entire received MP attribute byte-for-byte but cannot be encoded from a
  typed NLRI. For Table 2 protocols, on decode nonconforming Link Descriptors that combine Link
  Local/Remote Identifiers with addresses, carry link-local address descriptors, repeat or
  multi-value an MT-ID, use an OSPF MT-ID above 127, or carry an OSPF route type outside 1-6 are
  raw-retained, as are duplicate unknown Node Descriptor sub-TLV types; a missing or misshaped IGP
  Router-ID remains available in the typed model for analysis but is rejected by the encoder
  (Direct and Static accept any nonempty TLV 515). IS-IS reserved MT-ID R bits are
  ignored on receipt and re-encoded as zero (RFC 9552 §5.2.2.1). A BGP-LS IPv6 next-hop pair now
  serializes as `NextHopAddress::Ipv6LinkLocal`, like the other families.

### Changed

* The two RouteViews Kafka examples now use `rskafka` instead of the unmaintained `kafka` crate,
  which cannot talk to the Kafka 4.x brokers behind `stream.routeviews.org:9092`: KIP-896 removed
  the `ListOffsets` v0 and `Fetch` v0 requests it sends, so the broker closes the connection and the
  example panicked on `Consumer::create()`. `rskafka` negotiates API versions and consumes with
  `Fetch` v4. Neither example keeps a consumer group any more, so `real_time_routeviews_kafka_openbmp`
  follows the latest offset and `real_time_routeviews_kafka_to_mrt` archives from the earliest
  retained record of each partition, without committing offsets.

### Documentation

* A prefix decoded from the wire keeps the bits set after its prefix length (RFC 4271 §4.3 calls
  them irrelevant): the parser represents its input exactly, so `NetworkPrefix` now says that
  comparing by network needs `IpNet::trunc`, and a test pins the behaviour.

## v0.25.0 - 2026-11-29

The 0.25 line replaces the record-framing core and unifies how element attributes are resolved. The
beta sections below list every individual fix; this section is the headline set.

### Changed

* **New record-framing core**: records are framed once and the element iterator serves them from a
  borrowed view, so a filtered scan no longer decodes the attributes of a record it cannot match.
  Measured on a full rrc00 RIB (55,786,629 elements) with the input uncompressed and in page cache,
  single core: against the 0.24.0 release a full-table count drops from 39.8 s to 2.3 s, an
  origin-filtered scan from 55.4 s to 1.8 s, and a single-prefix query from 57.4 s to 1.0 s.
* **`RouteMonitoring` (BMP) gains `tlvs`**: BMP version 4 puts the UPDATE inside a TLV, so the TLV list
  is part of the parsed message (empty for version 3). Struct literals need the new field;
  `serde(default)` keeps payloads serialized before it deserializable.

### Added

* **BMP ADD-PATH**: `BmpSession` records the families the peer negotiated in its OPEN, keyed per peer,
  and `parse_bmp_msg_with_session` hands that to the decoder, so two path identifiers for one prefix
  come out as two routes. A family counts only where both directions advertised it (RFC 7911 §4).
* **BMP version 4, initial support**: Route Monitoring reads its UPDATE from the BGP Message TLV,
  Peer Up keeps its field layout and walks the trailing TLV block, Statistics Report ignores it; the
  message types whose layout cannot be separated from a TLV block are refused explicitly.

### Fixed

* Duplicate path attributes resolve first-wins on every element path, identically to the accessors.
* `AGGREGATOR` and `AS4_AGGREGATOR` are resolved by attribute type and decoded at their own width.
* TABLE_DUMP v1 elements merge `AS4_PATH`, and an AS4 merge keeps the confederation segments RFC 6793
  requires.
* A truncated attribute no longer satisfies the mandatory-attribute check, and an entry naming an
  unknown peer index skips that entry instead of dropping the rest of the record.
* `count_elems` returns the same answer twice and refuses a parser that was already read from.
* `RtrPduReader` keeps a partly read PDU, so a retry after `WouldBlock` resumes it instead of
  starting inside its body; Error Report framing must end exactly where its diagnostic text ends.
* BMP TLVs are parsed inside their declared length, and a core dump gets its own file per failure
  instead of overwriting a single path and panicking when the path is unwritable.

## v0.25.0-beta.2 - 2026-11-29

### Breaking changes

* **`RouteMonitoring` gains a `tlvs` field**: BMP version 4 puts the UPDATE inside a TLV, so the message's TLV list is now part of the parsed message, empty for version 3. Code that builds the struct with a literal needs the new field, and code that matches it exhaustively needs the new field named; a payload serialized before this release still deserializes, because the field is `serde(default)`.

### Added

* **`BmpSession` and `parse_bmp_msg_with_session`**: BMP carries no per-message ADD-PATH flag, so whether a Route Monitoring message's NLRI carry path identifiers is decided by the OPENs of that peer's session. `BmpSession` keys a peer by distinguisher, address and ASN, keeps both directions (the peer's and the monitored router's), and answers per message from the message's own `IS_ADJ_RIB_OUT` bit; a family counts only where the sender advertised `Send`/`SendReceive` and the receiver advertised `Receive`/`SendReceive`, as RFC 7911 §4 requires. Two path identifiers for one prefix now come out as two routes with distinct ids. The decoder still takes one switch per message, so a peer that negotiated ADD-PATH for some families only decodes its other families as if they carried identifiers; that limit is documented on `BmpSession::uses_add_path`. ([#363](https://github.com/bgpkit/bgpkit-parser/issues/363))

* **BMP version 4, for Route Monitoring, Peer Up and Statistics Report**: `parse_bmp_common_header` accepts version 4 (`draft-ietf-grow-bmp-tlv`) next to version 3. A version 4 Route Monitoring message reads its UPDATE only from the BGP Message TLV (type 7), refuses a message without one instead of scanning for a plausible UPDATE, and refuses a TLV whose value it does not fully consume; every TLV is kept raw on `RouteMonitoring::tlvs`. A version 4 Peer Up keeps the field layout it has in version 3 up to the two OPENs and walks the TLV block that follows by its declared lengths, so the session still learns its ADD-PATH families; those TLVs are consumed but not exposed yet. Peer Down, Initiation, Termination and Route Mirroring are refused with `ParserBmpError::UnsupportedMessageVersion`, because Peer Down's variable-length data field cannot be separated from a TLV block and the rest hand TLV values to string-typed version 3 structures. ([#362](https://github.com/bgpkit/bgpkit-parser/issues/362))

### Fixed


* **Elements now report the same attribute values as the `Attributes` accessors**: a duplicate attribute was resolved last-wins by the owned element walk and by the borrowed `ElemRef` walk, while `get_attr`, `effective_as_path` and `get_reachable_nlri` return the first occurrence. Both element paths now keep the first occurrence of ORIGIN, AS_PATH, AS4_PATH, NEXT_HOP, MED, LOCAL_PREF, ONLY_TO_CUSTOMER, MP_REACH_NLRI and MP_UNREACH_NLRI, and so do the record-level attribute prefilter that decides the `origin`, `origin_asn` and `origin_asns` filters, and the route iterator, which previously skipped records whose elements matched or reported a different copy.
* **`AGGREGATOR` and `AS4_AGGREGATOR` are resolved by attribute type, not by order**: RFC 6793 §4.2.3 sends a 4-octet aggregating AS as AS_TRANS in the 2-octet AGGREGATOR and the real value in AS4_AGGREGATOR, so the pair is answered by type: an AS_TRANS AGGREGATOR defers to AS4_AGGREGATOR and any other value stands. `Attributes::aggregator()`, the owned element walk and the borrowed `ElemRef` walk now share one `select_aggregator` rule and decode each type at its own width, so the answer no longer depends on which attribute arrived first.
* **TABLE_DUMP v1 elements merge AS4_PATH**: `table_dump_to_elem` read `as_path` directly while `TABLE_DUMP_V2` RIB entries went through `RelevantAttributes::path`, so a 2-octet AS_PATH of AS_TRANS plus an AS4_PATH reported origin AS23456 instead of the real 32-bit origin.
* **An AS4_PATH merge keeps the confederation segments RFC 6793 §4.2.3 requires**: `merge_aspath_as4path` stopped at the first segment once the number of prepended AS numbers reached zero, which dropped an AS_CONFED_SEQUENCE leading the path or adjacent to the prepended part. The ordered merge and the borrowed `ElemRef` wire merge both keep those segments now, and their element AS paths and origins agree for the same record.

* **A truncated attribute no longer counts as present**: `AttributeValidationState` now distinguishes "header seen", which duplicate detection needs, from "value present", which `has_attr` and the mandatory-attribute check need. A header whose declared length runs past the end of the attribute section used to set the bit before the length check, so an ORIGIN that never decoded satisfied the mandatory-attribute check.

* **An unknown peer index skips one RIB entry instead of the rest of the record**: the borrowed element iterator, the owned record iterator and `PendingElems` aborted the record at an entry naming a peer the peer table does not have, while the route iterator skipped that entry. The same file therefore returned different element counts through `bgp -m routes` and through element iteration.

* **`count_elems` returns the same answer twice**: the first call added `unserved_elems` without resetting it and the second saw an exhausted parser, so asking twice returned a different number. The answer is now cached on the parser.

* **`read_rtr_pdu` no longer loses bytes when a read fails mid-PDU**: it read the header and the body into a fresh buffer per call, so a retry after `WouldBlock` resumed inside the PDU. `RtrPduReader` keeps the partial PDU and resumes it; `read_rtr_pdu` remains as the one-shot wrapper.

* **Error Report framing must end where its error text ends**: the length check accepted trailing octets after the diagnostic text. It now requires the declared length to match the fields exactly, and refuses the message otherwise.

* **BMP TLVs are parsed inside their declared length**: the Route Mirroring information TLV and the Termination reason TLV read a fixed two octets while the TLV declared its own length, which left the parser out of step with the next TLV. A value that does not consume exactly the declared length is now a framing error.

* **A core dump cannot overwrite the previous one**: every failure wrote `mrt_core_dump`, so only the last one survived, and an unwritable path panicked inside the parser. Each dump now gets `mrt_core_dump.<n>` and a write failure is logged instead of aborting the parse.

* **Two documentation fixes**: `BmpPerPeerHeader`'s description of its `Eq`/`Hash` contradicted the implementation, which includes the timestamp (`strip_timestamp()` is what a map key uses); and `RTR_MAX_PDU_LEN`'s doc implied a check that no PDU type can trigger, because the 65,535-octet cap belongs to the ASPA PDU that this crate does not parse yet.

## v0.25.0-beta.1 - 2026-11-28

### Added

* **`BgpkitParser::next_record_elems`**: iterates the elements of a record as borrowed views (`RecordElems`, `ElemRef`) that read the parser's own record buffer. The AS path and community accessors allocate nothing; a dump entry's `next_hop()` and every `to_bgp_elem()` do, and an update's next hop is decoded once per record rather than once per element. It serves `TABLE_DUMP_V2` `RIB_AFI` records and `BGP4MP_AS4` message records through one element type, so an update's elements share a single attribute block and a RIB entry's attributes are read from the record body. A record it cannot serve says so once; a parser carrying filters refuses the path rather than return unfiltered elements, and a record that yields no element (an end-of-RIB marker, say) comes back as an empty batch that `is_empty()` identifies. `ElemRef` exposes the hot fields directly and `to_bgp_elem` materialises the rest, which is the two-cost model this API is built around.

* **`BgpkitParser::count_elems`**: counts the elements a parser would yield without building them, by walking the borrowed batches entry by entry and, for a record the borrowed view does not serve, counting what the owned path produces for that record, so the total matches `into_elem_iter().count()` exactly. On the rrc00 `bview` of 2026-10-14 it answers 55,786,629 in 18.4 G instructions and 2.3 s against 270.4 G and 31.5 s (14.7x); the same count over a 15-minute updates file costs 5.4 G against 10.0 G (1.9x). It returns `None` for a text-dump parser and for one carrying filters, where `into_elem_iter` remains the answer. The CLI's `-e` takes this path when neither filters nor `--recover` are in play.

### Changed

* **Element iteration is faster, with unchanged output**: MRT records are now framed once into a reusable buffer, and elements read their attributes from borrowed views of it instead of from an owned decode of every attribute. On the rrc00 `bview` of 2026-10-14 an element scan costs 188.6 G instructions against 270.4 G (1.43x, 20.1 s against 30.8 s), a full PSV export 537.5 G against 1304.7 G (2.43x, 52.1 s against 151.8 s), and a one-prefix query 2.4 G against 264.5 G because the record never reaches the parser; a 15-minute updates file costs 10.2 G against 10.0 G, i.e. no measurable change. The rendered bytes are identical to the previous release, compared end to end through PSV over a whole dump and a whole updates file, plus a field-by-field comparison of the borrowed update view against the owned one.

* **Filters are pushed down before elements are built**: a filter that can be decided from the record header (prefix, address family, peer, timestamp, type) now skips the record, and an origin filter, which the attribute bytes can decide, now skips the entry. The decision refuses to answer whenever the bytes cannot decide it (a truncated attribute block, `AS4_PATH`, a path ending in a multi-member `AS_SET`, a 2-byte-ASN `BGP4MP` record), so it only ever skips work that could not have produced a match. A community or AS path expression is not decided from bytes at all: those values are written out by the renderer, and emulating that spelling is the kind of code that drifts from it, so such a filter reads every element and costs what it did before. Record iteration still drops records that produce no matching element.

* **A filter no longer doubles the elem conversion work**: an elem iterator now filters the elems it builds instead of making the record iterator test each record first. The record-level test cloned the record and converted every elem of it to decide whether the record matched, and the elem iterator then converted the same record again, so a filtered run parsed every record twice. On the rrc00 bview of 2026-10-14 a prefix filter cost 29.8% more instructions than no filter at all; it now costs 2.9%. Output is unchanged.

* **A skipped record no longer reports a parse error**: when a filter decides a record from its header or attribute bytes, that record is never parsed, so a malformed record the filter rejects no longer logs a parse error, a Zebra-compatibility warning, or an attribute-truncation warning. A record that is parsed and then fails reports the error once, and iteration continues with the record behind it. Output is unchanged.

### Fixed

* **RTR Router Key PDU wire layout was shifted by two octets in both directions**: [RFC 8210 §5.10](https://datatracker.ietf.org/doc/html/rfc8210#section-5.10) places `flags` and the reserved zero byte in bytes 2 and 3 of the 8-byte common header, followed by the 20-byte Subject Key Identifier at `8..28`, the 4-byte ASN at `28..32`, and the Subject Public Key Info at `32..`. Both `parse_rtr_pdu` and `RtrRouterKey::encode` instead treated `flags` and `zero` as two payload bytes after an all-zero header session field (`flags` at byte 8, SKI at `10..30`, ASN at `30..34`, SPKI at `34..`), so decoding a conforming PDU read `SKI[0]` as `flags` and built the ASN from the last two SKI octets plus the high two octets of the real ASN, while encoding wrote header `flags = 0` (which peers read as a withdrawal) with the key fields shifted by two octets. Both directions now use the RFC 8210 offsets (`flags` in header byte 2, zero in byte 3, SKI at `8..28`, ASN at `28..32`, SPKI at `32..`), and `RTR_ROUTER_KEY_MIN_LEN` drops from `34` to `32` to match the fixed layout. ([#370](https://github.com/bgpkit/bgpkit-parser/issues/370))

## v0.24.0 - 2026-11-06

### Breaking changes

* **`Afi` and `Safi` gain the EVPN family and `ExtendedCommunity` gains `MacMobility`**: `Afi::L2vpn` (25) and `Safi::Evpn` (70) now parse instead of failing, and the MAC Mobility extended community (type `0x06`, sub-type `0x00`) parses into `ExtendedCommunity::MacMobility { sticky, sequence }` instead of a raw 8-byte blob. `ExtendedCommunity::Raw` now reports the registered type of an undecoded community (`Evpn` for the other EVPN sub-types) rather than `Unknown`. Downstream exhaustive matches on these enums need a new arm. ([#355](https://github.com/bgpkit/bgpkit-parser/pull/355))

### Added

* **EVPN NLRI support** ([RFC 7432](https://datatracker.ietf.org/doc/html/rfc7432), [RFC 9136](https://datatracker.ietf.org/doc/html/rfc9136)): `MP_REACH_NLRI` and `MP_UNREACH_NLRI` for AFI 25 / SAFI 70 decode into `Nlri::evpn_nlris`, one `EvpnNlri` per route with its route distinguisher and a route-type-specific body: type 2 (MAC/IP advertisement: ESI, Ethernet tag, MAC, optional IP, label), type 3 (inclusive multicast), and type 5 (IP prefix). Route types 1 and 4 keep their octets in `EvpnRoutePayload::Raw`, and an EVPN end-of-RIB marker decodes to an empty list. Until now an EVPN BMP feed produced only `AttributeValue::Raw` and no fields at all. The encoder writes the same routes back, so `MrtRecord::try_from(&BmpMessage)` keeps converting EVPN route monitoring messages, and text output renders an `ANNOUNCED (EVPN)` / `WITHDRAWN (EVPN)` section instead of dropping them. ([#355](https://github.com/bgpkit/bgpkit-parser/pull/355))
* **MAC Mobility extended community encoder**: `ExtendedCommunity::MacMobility` re-encodes to the 8 wire octets, so a decoded EVPN route survives a decode/encode round trip of its communities. ([#355](https://github.com/bgpkit/bgpkit-parser/pull/355))

### Fixed

* **Withdrawals are no longer lost when the ADD-PATH guess cannot frame an NLRI block that starts with the default route**: `parse_nlri_list` took a leading `0x00` byte as an ADD-PATH path identifier, kept that reading for the rest of the block, and retried at the failure position, so a withdrawn list beginning with `0.0.0.0/0` or `::/0` dropped prefixes in the middle of the list, and a list that failed both ways left the message with none of those withdrawals: the classic IPv4 fields came back as an empty list plus a `MalformedNlri` finding, and a failing `MP_UNREACH_NLRI` attribute was kept raw with an `OptionalAttributeError` finding. The ADD-PATH guess is now all-or-nothing for the block, and a failed guess re-parses the block from its start, which keeps ADD-PATH data wrapped in a non-ADD-PATH record (issue [#31](https://github.com/bgpkit/bgpkit-parser/issues/31)) decoding with its path ids. A block whose bytes frame under both readings is still decoded as ADD-PATH, so a short non-ADD-PATH list of that shape keeps the old reading. In RIPE RIS 2026-02 updates files a 1020-withdrawal message and a 166-withdrawal message returned nothing, and a 627-withdrawal message kept its element count while losing 11 real prefixes and inventing 7. ([#360](https://github.com/bgpkit/bgpkit-parser/issues/360))

## v0.23.0 - 2026-10-17

### Breaking changes

* **`ParserError` is now `#[non_exhaustive]` and gains `OversizedRecord { length }`**: an MRT header declaring a body over the 16 MiB limit now returns this variant instead of `Unsupported("MRT message too large: …")`. The `Display` text is unchanged. Downstream exhaustive matches need a wildcard arm; future variants will not break them again, matching `ParserBmpError` and the model error enums.
* **`ParserBmpError` carries the failing value and is `#[non_exhaustive]`**: `From<io::Error>` and the unknown-message-type conversion collapsed every failure into `InvalidOpenBmpHeader` and dropped the cause; they now return the new `IoError { kind, message }` and `UnknownMessageType(u8)` variants. Downstream matches on the enum now need a wildcard arm: `#[non_exhaustive]` means the two new variants cannot be covered by adding arms alone.

### Added

* **BGP Domain Path (D-PATH) attribute support** ([RFC 10039](https://datatracker.ietf.org/doc/html/rfc10039)): path attribute type 36 now parses into `AttributeValue::DomainPath(DomainPathAttribute)` — segments of `DomainPathDomain { global_admin, local_admin, isf_safi_type }` — and re-encodes byte-identically instead of falling into the `Unknown` raw catch-all. Malformed values, and a D-PATH on a family other than IPVPN or EVPN, become RFC 7606 validation findings with the bytes retained raw, and the encoder refuses values it cannot represent. Text rendering and byte-level dissection label the attribute `BGP_DOMAIN_PATH`.
* **`--color auto|always|never` for `--format text`**: colors session keys, section headers, prefixes, and next-hop values with ANSI accents that follow the terminal theme. `auto` (the default) colors only when stdout is a terminal; `NO_COLOR` disables coloring and `CLICOLOR_FORCE` forces it. Library callers opt in with `render::text::Style::ansi()` plus the new `format_record_with_style` / `format_record_with_hex_and_style`; `format_record` and the unstyled output are unchanged, since styling is a post-pass over the rendered block.
* **`parse_ris_live_message_iter`**: parses one RIS Live JSON message into an iterator over its elems instead of a `Vec`. Every elem carries its own copy of the message's AS path and communities, so collecting a message that announces many prefixes needs memory proportional to prefixes × path length; the iterator makes those copies one elem at a time. `parse_ris_live_message` is unchanged and now builds on it.

### Changed

* **Internal cleanups, no behavior change**: the MP next-hop encoder (`encode_mp_next_hop`) is shared by the `NEXT_HOP` and MP_REACH encoders instead of being duplicated, `AsPathSegment` hashing skips the sort when a set is already ordered, `Elementor::record_to_elems` logs peer-table conversion errors as its documentation promises, the invariant `unreachable!()` arms state their invariant, and both the crate-wide `uninlined_format_args` allow and a module-wide `#![allow(unused)]` are removed.
* **`--format text` session labels are now `PEER`/`LOCAL`**: the endpoint lines read `PEER: <peer_ip> AS<peer_asn>` and `LOCAL: <local_ip> AS<local_asn>`, matching the peer/local names MRT ([RFC 6396](https://www.rfc-editor.org/rfc/rfc6396.html)) uses for the same fields instead of the ambiguous `FROM`/`TO`. The rendered values are unchanged.
* **Record parse errors are logged once per parser**: the default, raw, update and route iterators log the first `ParseError` of a parser at `error` level and later ones at `debug` level. A corrupted stream re-synchronises header by header, which previously emitted one `error` line per 12 bytes of damaged input. Other error classes are logged as before.
* **Faster elem conversion**: `into_elem_iter` is about 24% faster on updates and 21% faster on RIB dumps, mostly from fewer copies and allocations when building elems; output is unchanged.

### Fixed

* **Iterators stay aligned after an unknown MRT entry type**: `chunk_mrt_record` rejected an unknown entry type after reading only the 12-byte header, so `into_record_iter`, `into_elem_iter`, `into_raw_record_iter` and the fallible iterators read the record body as the next header and misparsed or dropped every record after it. The body is now consumed first, and the error's `bytes` hold the whole record. `into_diagnostic_iter` reports the record as a `ParseError` event and continues, where it previously stopped at any framing error.
* **Iterators stop at an oversized MRT length**: after a header declaring a body over 16 MiB, the default and fallible iterators read that body as headers. The default iterators now log the new `OversizedRecord` error and end, and the fallible iterators yield it once and end. `into_recovering_record_iter` still scans forward.
* **RIS Live JSON elems carry `origin_asns`**: `parse_ris_live_message` left `origin_asns` empty, so an `origin_asn` filter never matched an elem parsed from RIS Live's JSON fields. It is now derived from the AS path, as `parse_ris_live_message_raw` and the MRT iterators already did.
* **Dissection span correlation is linear in the number of warnings**: `span_record_warnings` (used by `DiagnosticIterator::with_dissection`) walked the whole dissection tree once per warning, so a BGP UPDATE carrying thousands of duplicate attributes took tens of seconds to diagnose. The tree is now indexed by field name once per record. Spans are unchanged.
* **Fallible iterators stop after a fatal stream read error**: `into_fallible_record_iter`, `into_fallible_elem_iter`, `into_fallible_update_iter` and `into_fallible_route_iter` now yield a framing I/O or decompression error once and then end, instead of polling a spent decoder indefinitely. An `Interrupted`/`WouldBlock` read stays retryable only when it consumed no framing bytes, and skippable malformed records are unchanged ([#350](https://github.com/bgpkit/bgpkit-parser/pull/350)).

### Contributors

* @ties — faster elem conversion ([#348](https://github.com/bgpkit/bgpkit-parser/pull/348)), `parse_ris_live_message_iter` and RIS Live origin ASNs, once-per-parser parse error logging, linear-time dissection span correlation, MRT framing after unknown entry types and oversized lengths

## v0.22.0 - 2026-09-10

### Breaking changes

* **MSRV raised to Rust 1.88** ([#338](https://github.com/bgpkit/bgpkit-parser/pull/338)): `rust-version` in `Cargo.toml` is now 1.88.0. The `idna_adapter` dev-dependency pin is removed as it is no longer needed.
* **`Announcement::next_hop` is now the verbatim RIS Live string** ([#339](https://github.com/bgpkit/bgpkit-parser/pull/339)) (`String`, was `IpAddr`): the field can carry a comma-joined RFC 2545 global + link-local pair (see Fixed below), so like `prefixes` it now keeps the wire value — parse it with `NextHopAddress`'s new `FromStr`. Related edges: `NextHopAddress`'s `Display` renders a pair comma-joined (round-tripping with `FromStr`), and `BgpModelsError` gains a `NextHopParsingError` variant.
* **`BgpModelsError` and `ParserRisliveError` are now `#[non_exhaustive]`** ([#340](https://github.com/bgpkit/bgpkit-parser/pull/340)): both enums gain a variant in this cycle (`NextHopParsingError`, `UnparsedMessageBody`), and future additions will no longer break exhaustive matches downstream.
* **`parse_ris_live_message` now errors on a body it could not deserialize** ([#340](https://github.com/bgpkit/bgpkit-parser/pull/340)): a frame that declares a message type this crate decodes but whose body fails to parse returns `ParserRisliveError::UnparsedMessageBody` with the underlying reason, where it previously returned `Ok(vec![])`. The flattened `RisMessage::msg` `Option` hid such failures, which is how the comma-joined next-hop bug (see Fixed below) dropped a frame's routes without a trace. Frames whose message type this crate does not decode still return no elems.

### Dependencies

* **Updated `oneio` dependency from 0.25 to 0.26** ([#338](https://github.com/bgpkit/bgpkit-parser/pull/338)): clears the suppaftp advisory ([RUSTSEC-2026-0271](https://rustsec.org/advisories/RUSTSEC-2026-0271.html)) that `cargo audit` reported via oneio 0.25's lockfile entry.
* **Updated `ts-rs` dependency from 11 to 12** ([#335](https://github.com/bgpkit/bgpkit-parser/pull/335)).

### Added

* **Layered text output format** ([#333](https://github.com/bgpkit/bgpkit-parser/pull/333)) (`render::text::format_record`, `--format text`): one human-readable, indented block per MRT record — session context (`TIME`/`TYPE`/`FROM`/`TO`), `UPDATE:` sections with withdrawn/announced prefixes (including those carried in MP_REACH/MP_UNREACH) and every path attribute, `OPEN:` capabilities, session states, RIB entries, the peer table, and full legacy type-5 records. RFC 7606 validation findings render under `WARNINGS:` when present. The format is designed around this crate's own models and `Display` vocabulary — inspired by bgpdump's human-readable output, not byte-compatible with it. Rendering is a pure function of the record. In the CLI, `--format text` always uses record-level output (implies `--level records`); the other formats follow `--level` and default to elems.
* **`--hex` flag** ([#334](https://github.com/bgpkit/bgpkit-parser/pull/334)): include each record's original wire bytes as hex in record-level output — a `HEX:` line at the end of `--format text` blocks, a `hex` field in `--format json`/`json-pretty` records. Designed as the pipe from filtered CLI output into byte-level tools (e.g. wirescope's hex paste input): `bgpkit-parser -p 8.8.8.0/24 --format text --hex updates.mrt.gz` yields blocks whose `HEX:` line can be pasted straight into a dissector. Bytes come from a new library iterator, `BgpkitParser::into_filtered_raw_record_iter()` — raw MRT records with the same record-level filter semantics as `into_record_iter`, yielding the untouched original bytes (no re-encoding, so attribute-ordering quirks such as BGP-LS hash-map iteration can never alter the output). The flag implies `--level records`, requires text/json/json-pretty formats, is mutually exclusive with `--recover`, and is ignored by count-only runs (`-e`/`-r`), which keep the normal counting pipelines and their per-elem filter semantics.
* Record-level filter semantics are now explicit ([#334](https://github.com/bgpkit/bgpkit-parser/pull/334)): records that produce no elems (KEEPALIVE, OPEN, NOTIFICATION, state changes) never match elem-oriented filters and are dropped from record iteration while filters are active — a `debug!` line notes each drop.
* **`NextHopAddress` text form and scope-aware accessors** ([#339](https://github.com/bgpkit/bgpkit-parser/pull/339)): `FromStr` parses a single address or a comma-joined RFC 2545 pair (stored positionally as `Ipv6LinkLocal`); `global_addr()` resolves a pair by scope rather than position, and `link_local_addr()` returns the link-local half, if any.

### Fixed

* **RIS Live link-local next hops no longer drop UPDATEs** ([#339](https://github.com/bgpkit/bgpkit-parser/pull/339)): an RFC 2545 global + link-local pair arrives as one comma-joined string (`"next_hop": "2001:db8::1,fe80::1"`), which failed `IpAddr` deserialisation; because `RisMessage::msg` is a flattened `Option`, the error surfaced as `msg: None` and the frame's announcements and withdrawals were silently discarded — ~20% of UPDATE frames (15,706 of 77,075 in a 20-second full-feed capture on 2026-09-10). `next_hop` is now kept verbatim; `parse_ris_live_message` resolves pairs by scope and returns `ElemIncorrectIp` for unparseable values instead of silently returning no elems. Regression fixtures with captured frames live in `tests/fixtures/rislive/`; `tests/rislive_frames.rs` also cross-checks the JSON and raw-bytes parsers against each other.
* **Two-address next hops resolve by scope in elem conversion** ([#339](https://github.com/bgpkit/bgpkit-parser/pull/339)): the MRT/raw path took the first address of an `Ipv6LinkLocal`/`VpnIpv6LinkLocal` next hop positionally, so a pair with the link-local address first yielded `fe80::`. The MRT/raw path, the RIS Live JSON path, and `Nlri::next_hop_addr()` now share `NextHopAddress::global_addr()`.
* **BGP-LS next hops resolve RFC 2545 pairs by scope** ([#340](https://github.com/bgpkit/bgpkit-parser/pull/340)): `parse_link_state_nlri` took the first address of an `Ipv6LinkLocal`/`VpnIpv6LinkLocal` next hop positionally, so a reversed pair put the link-local address in the BGP-LS NLRI; it now uses `NextHopAddress::global_addr()`, matching the other elem conversion paths.
* **RIS Live peer-state message type** ([#338](https://github.com/bgpkit/bgpkit-parser/pull/338)): the live stream sends peer-state messages with `"type": "STATE"`, not `"type": "RIS_PEER_STATE"` as documented in the RIPE RIS Live documentation and schema. `RisMessageEnum::RIS_PEER_STATE` now deserializes from both `STATE` and `RIS_PEER_STATE` and serializes as `STATE`, matching the live stream. To be re-validated against RIPE's documentation and schema on/after January 2027.

### Contributors

* @ties — RIS Live peer-state message type ([#338](https://github.com/bgpkit/bgpkit-parser/pull/338)), comma-joined IPv6 next hops and scope-resolved next-hop conversion ([#339](https://github.com/bgpkit/bgpkit-parser/pull/339))

## v0.21.0 - 2026-08-21

### Examples restructure

* **Restructured `examples/` and its README index**: the README taxonomy was reorganized (Quickstart, Iteration Models, Filtering and Policy, Encoding and Export, Batch and Broker, Real-time Streams, Attributes and Metadata, Diagnostics/Dissection/Error Handling, RPKI, Standalone/WASM); `bgp_open_role_pcap.rs` (previously unlisted) and `safi_scan.rs` were indexed, and the duplicate `mrt_debug.rs` entry was removed. Three new examples cover previously undocumented features: `dissect_mrt.rs` (rendering `DissectionNode` trees with byte-offset gutters), `ris_live_raw_full.rs` (`parse_ris_live_message_raw_full` on an embedded real message), and `encode_as_path.rs` (the `AsPath`/`As4Path` variant split, `EncodingError::ValueTooLarge`, and the AS_TRANS migration shape).
* **Updated `idna_adapter` dependency from =1.2.0 to =1.2.2** ([#328](https://github.com/bgpkit/bgpkit-parser/pull/328)).

### Breaking changes

* **`DiagnosticIterator` event redesign**: `DiagnosticEvent::Record` and `::Validation` merge into a single `Record { record, raw, warnings }` variant — an empty `warnings` vector means the record parsed clean, and every record now carries its original `RawMrtRecord` bytes (previously only `Validation` and `ParseError` did). `ParseError` gains a `partial: Option<DissectionNode>` field: a best-effort dissection tree showing how far the record's structure could be walked before the failure. Pattern matches on the old shapes must be updated.
* **`AttributeValue::AsPath` / `AttributeValue::Aggregator` variant split** ([#329](https://github.com/bgpkit/bgpkit-parser/issues/329)): the `is_as4: bool` field conflated the wire attribute type (AS_PATH type 2 vs AS4_PATH type 17; AGGREGATOR type 7 vs AS4_AGGREGATOR type 18) with the AS-number segment width, so building an announcement for a 4-octet session with `is_as4: true` silently emitted AS4_PATH (type 17) — an attribute RFC 6793 §4.2 reserves for 2-octet sessions. The flag is now structural, mirroring `MpReachNlri`/`MpUnreachNlri`:

  | Before | After |
  | --- | --- |
  | `AttributeValue::AsPath { path, is_as4: false }` | `AttributeValue::AsPath(path)` |
  | `AttributeValue::AsPath { path, is_as4: true }` | `AttributeValue::As4Path(path)` |
  | `AttributeValue::Aggregator { asn, id, is_as4: false }` | `AttributeValue::Aggregator { asn, id }` |
  | `AttributeValue::Aggregator { asn, id, is_as4: true }` | `AttributeValue::As4Aggregator { asn, id }` |

  To build announcements for a 4-octet session, use `AsPath` (or `path.into()`) and pass `AsnLength::Bits32` to `encode_to`; segments encode as 4-octet automatically. `As4Path` / `As4Aggregator` are for the RFC 6793 2-octet-session fallback and for reproducing captured migration attributes; their values always encode with 4-octet AS numbers. Serde note: the JSON shape of these variants changes from `{"AsPath": {"path": ..., "is_as4": ...}}` to `{"AsPath": [...]}` / `{"As4Path": [...]}`.
* **`Attributes::as_path()` semantics**: now returns only the AS_PATH (type 2) attribute value. Previously it returned whichever path attribute appeared last — preferring AS4_PATH when both were present, without merging. Use the new `effective_as_path()` for the RFC 6793 §4.2.3 merged path.
* **Encoding errors instead of silent AS-number truncation** ([#329](https://github.com/bgpkit/bgpkit-parser/issues/329)): encoding an AS number above 65535 into a 2-octet AS_PATH segment or AGGREGATOR now returns `EncodingError::ValueTooLarge` instead of silently writing the low 16 bits (e.g. 400644 → 7428). Substitute `AS_TRANS` (23456) or use `As4Path` / `As4Aggregator` explicitly. AGGREGATOR's AS-number width now follows the session's `asn_len` like AS_PATH, instead of the `Asn` value's internal 2/4-octet flag.

### Added

* **Byte-level dissection (Wireshark-style field trees)** ([#332](https://github.com/bgpkit/bgpkit-parser/pull/332)): new opt-in dissectors produce a `DissectionNode` tree in which every protocol field carries its byte range. `dissect_bgp_message` (`src/parser/bgp/dissect.rs`) covers the BGP header and all five message types — UPDATE fields walk into attribute internals (AS_PATH segments, communities of all three families, MP_REACH/MP_UNREACH structure, AIGP TLVs, aggregator components) and per-prefix NLRI; `dissect_mrt_record` / `dissect_mrt_bytes` (`src/parser/mrt/dissect.rs`) cover the MRT common header (including ET microsecond fields), the BGP4MP subheader (message and state-change layouts, old-Zebra compat detection), and delegate into the embedded BGP message so all layers share one offset coordinate space. Dissectors are separate best-effort passes — never on default parsing paths — and never fail: truncated input yields a partial tree, which is the basis for "edit a byte, see where parsing breaks" tooling.
* **`DiagnosticIterator::with_dissection()`** ([#332](https://github.com/bgpkit/bgpkit-parser/pull/332)): upgrades the diagnostic iterator to yield `DissectedDiagnosticEvent` — every `Record` event gains the full dissection tree and its warnings become `SpannedWarning`s (`{ span, warning }`) anchored to the bytes they concern. Span correlation is post-hoc (`span_record_warnings`, also public): attribute-keyed warnings point at the matching `bgp.attr.{code}` node (Nth occurrence for duplicates), NLRI warnings at their section, with fallbacks to enclosing sections. `record_validation_warnings` is now public for custom investigation pipelines.
* **WASM dissection and full-fidelity exports** ([#332](https://github.com/bgpkit/bgpkit-parser/pull/332)): `dissectBgpMessage(data, fourByteAsn?)` returns the field tree for one BGP message; `dissectMrtRecord(data)` returns `{ tree, bytesRead }` for one MRT record; `parseBgpUpdateFull(data)` returns `{ elems, attributes, validationWarnings }` — the sibling of `parseRisLiveMessageRaw` for arbitrary BGP wire bytes. All three are exposed across Node.js, bundler, and web targets with TypeScript definitions (generated `DissectionNode`/`Span`/`SpannedWarning` types via ts-rs, plus fixtures and type-drift checks).
* **`Attributes::effective_as_path()`**: returns the RFC 6793 §4.2.3 effective AS path — AS_PATH and AS4_PATH merged when both are present, otherwise whichever exists — so callers no longer need to reimplement the merge logic. Also adds `Attributes::as4_path()` for raw access to the type-17 attribute.
* **Full-fidelity RIS Live raw parsing** ([#331](https://github.com/bgpkit/bgpkit-parser/pull/331), [#297](https://github.com/bgpkit/bgpkit-parser/issues/297)): `parse_ris_live_message_raw_full` decodes a RIS Live `ris_message` envelope from its hex `data.raw` BGP wire bytes and returns `RisLiveRawFull { meta, elems, attributes, validation_warnings }`. Unlike the elem-only APIs, `attributes` preserves everything the elem conversion drops (originator ID, cluster list, AIGP, BGP Prefix-SID, raw-retained BGPSEC_PATH/ATTR_SET, ...) and `validation_warnings` surfaces RFC 7606 parse findings. The existing `parse_ris_live_message_raw` is unchanged; the full parser's `elems` are identical to it by construction.
* **WASM RIS Live exports** ([#331](https://github.com/bgpkit/bgpkit-parser/pull/331)): the `@bgpkit/parser` npm package now exposes `parseRisLiveMessageJson(message)` (RIS Live's JSON-projected UPDATE fields, no `includeRaw` needed) and `parseRisLiveMessageRaw(message)` (requires `socketOptions.includeRaw = true`; returns `{ meta, elems, attributes, validationWarnings }` with full attribute fidelity) across the Node.js, bundler, and web targets. The `wasm` cargo feature now includes `rislive`.
* **Generated TypeScript types** for the WASM attribute surface ([#331](https://github.com/bgpkit/bgpkit-parser/pull/331)): a new opt-in `ts-rs` cargo feature generates `Attribute`, `AttributeValue` (fully typed common variants; opaque `Record<string, unknown>` for the long tail), `BgpValidationWarning`, `Nlri`, `NextHopAddress`, and the community types into `src/wasm/js/generated/` via `TS_RS_EXPORT_DIR=src/wasm/js/generated cargo test --features ts-rs,rislive`. Generated files are committed. `ExtendedCommunity` in the shipped `.d.ts` is upgraded from an opaque `Record<string, unknown>` to the fully generated union, and the hand-written `BgpElem` declaration gains the previously missing `unknown`/`deprecated` fields.
* **Type-drift CI** ([#331](https://github.com/bgpkit/bgpkit-parser/pull/331)): a new `wasm-types` job regenerates the ts-rs bindings and golden JSON fixtures (`src/wasm/test/fixtures/`, one per `AttributeValue` variant plus elems, warnings, and an end-to-end RIS Live raw parse), fails on `git diff`, and type-checks the fixtures against the shipped `.d.ts` (`src/wasm/test/type-check/`). Any Rust model change that alters the WASM JSON output must regenerate both.
* `BgpValidationWarning` now implements `serde::Serialize` so RFC 7606 warnings can cross the WASM/JSON boundary.

### Fixed

* **RFC 6793 §4.2.3 AS_PATH/AS4_PATH merge now trims across segment boundaries** ([#330](https://github.com/bgpkit/bgpkit-parser/pull/330)): `AsPath::merge_aspath_as4path` previously aligned the two paths segment-by-segment, producing wrong merges whenever segment boundaries did not line up (e.g. AS_PATH `[1,2] [3,4]` with AS4_PATH `[9,10]` merged to `[9,10] [3,4]` instead of `[1,2] [9,10]`). It now keeps exactly `route_len(AS_PATH) - route_len(AS4_PATH)` AS numbers from the leading part of the AS_PATH and prepends them to the whole AS4_PATH, per the RFC. This also corrects elem-level merged paths, which use the same function.
* **Elem-to-attributes conversion no longer mislabels 4-octet paths as AS4_PATH**: converting a `BgpElem` back to attributes derived `is_as4` from whether the origin AS number was 4-octet, which re-encoded such paths as type 17 on any session ([#329](https://github.com/bgpkit/bgpkit-parser/issues/329)).

## v0.20.0 - 2026-08-16

### Breaking changes

* **Fallible encoding** ([#313](https://github.com/bgpkit/bgpkit-parser/issues/313)): all encode paths now return `Result<_, EncodingError>` instead of silently truncating values that do not fit their wire-format fields. There are no panicking wrappers; callers that want the old "just give me bytes" ergonomics can `.unwrap()`. Migration table:

  | Before | After |
  | --- | --- |
  | `Attribute::encode(asn_len) -> Bytes` | `-> Result<Bytes, EncodingError>` (also `encode_to(asn_len, &mut BytesMut)`) |
  | `Attributes::encode(asn_len) -> Bytes` | `-> Result<Bytes, EncodingError>` (also `encode_to`) |
  | `BgpOpenMessage::encode() -> Bytes` | `-> Result<Bytes, EncodingError>` |
  | `BgpUpdateMessage::encode(asn_len) -> Bytes` | `-> Result<Bytes, EncodingError>` |
  | `BgpMessage::encode(asn_len) -> Bytes` | `-> Result<Bytes, EncodingError>` |
  | `TableDumpMessage::encode() -> Bytes` | `-> Result<Bytes, EncodingError>` |
  | `RibEntry::encode()` / `RibAfiEntries::encode() -> Bytes` | `-> Result<Bytes, EncodingError>` |
  | `PeerIndexTable::encode()` / `GeoPeerTable::encode() -> Bytes` | `-> Result<Bytes, EncodingError>` |
  | `PeerIndexTable::add_peer(peer) -> u16` | `-> Result<u16, EncodingError>` (rejects the 65,536th peer instead of wrapping the id) |
  | `MrtMessage::encode(sub_type)` / `Bgp4MpMessage::encode(asn_len)` / `MrtRecord::encode() -> Bytes` | `-> Result<Bytes, EncodingError>` |
  | `MrtRibEncoder::process_elem(&elem)` | `-> Result<(), EncodingError>` |
  | `MrtRibEncoder::export_bytes()` / `MrtUpdatesEncoder::export_bytes() -> Bytes` | `-> Result<Bytes, EncodingError>` |

  `EncodingError` has two variants: `ValueTooLarge { field, actual, max }` for wire-capacity overflows and `Unencodable { field, reason }` for values with no valid wire representation (ATTR_SET, RIB_GENERIC, OPEN parameter type 255, labeled NLRI with an empty label stack).
* **Legacy MRT enum variants**: `MrtMessage` gains `TableDumpMessageBatch` and `LegacyBgp`, and `MrtUpdate` gains `LegacyBgpUpdate`. Downstream exhaustive matches must handle the new variants.
* **Traffic Engineering attribute variant**: `AttributeValue` gains `TrafficEngineering` ([#290](https://github.com/bgpkit/bgpkit-parser/issues/290)). The code-24 BGP Traffic Engineering attribute (RFC 5543), previously raw-retained, now parses to this typed variant. Downstream exhaustive matches must handle the new variant.
* **Link Bandwidth extended community variant**: `ExtendedCommunity` gains `LinkBandwidth` ([#299](https://github.com/bgpkit/bgpkit-parser/issues/299)). Two-octet AS-specific extended communities with subtype 0x04 (RFC 10005 link bandwidth) now parse to this variant instead of `TransitiveTwoOctetAs` / `NonTransitiveTwoOctetAs`, changing their `Display` and serde representations (wire encoding is byte-identical). Downstream exhaustive matches must handle the new variant.
* **`Tlv::length()` and `SubTlv::length()` removed**: both silently saturated at `u16::MAX`; encoders now compute checked lengths internally.
* **`OptParam` no longer has a `param_len` field**: the field was redundant now that the encoder always derives the wire length from `param_value`, and the parser recomputes it on read. Construct `OptParam` with just `param_type` and `param_value`.
* **Quagga BGP states**: `BgpState` gains the implementation-specific `Clearing` and `Deleted` variants for wire values 7 and 8. Downstream exhaustive matches must handle the new variants.
* **ROUTE-REFRESH message variant**: `BgpMessage` gains `RouteRefresh(BgpRouteRefreshMessage)` and `BgpMessageType` gains `ROUTE_REFRESH` for BGP message type 5 (RFC 2918), previously rejected as "Unknown BGP Message Type". Downstream exhaustive matches must handle the new variants.

### Added

#### Parser interfaces

* **Unified MRT/text-dump parser API** ([#321](https://github.com/bgpkit/bgpkit-parser/pull/321)): `BgpkitParser` gains three new constructor groups that integrate text dumps into the standard `for elem in parser` iteration loop. `new_text(path)` / `from_text_reader(r)` parse a known text dump; `new_auto(path)` / `from_auto_reader(r)` peek the first bytes and auto-dispatch to the text or MRT path. Both text-dump paths **stream elements lazily** — one route line at a time, constant memory — via a new `TextDumpElemIterator`. All existing filter methods (`add_filter`, `with_filters`, etc.) work on both paths. The default `new(path)` constructor remains MRT-only.
* **Diagnostic MRT iterator** ([#324](https://github.com/bgpkit/bgpkit-parser/pull/324), [#303](https://github.com/bgpkit/bgpkit-parser/issues/303)): added `into_diagnostic_iter()` for record-level malformed-data investigation. It emits clean records, recoverable RFC 7606 validation findings with original MRT bytes, and fatal parse errors with available header and byte context.
* **Experimental resumable HTTP reader** ([#323](https://github.com/bgpkit/bgpkit-parser/pull/323)): `BgpkitParser::new_resumable_http` uses oneio's range-request reader to resume interrupted HTTP(S) downloads without changing the behavior of `new`. Unsupported Range requests or inconsistent resumed responses return an error ([#288](https://github.com/bgpkit/bgpkit-parser/issues/288)).
* **Cisco `sh ip bgp` text dump parsing** ([#320](https://github.com/bgpkit/bgpkit-parser/issues/320)): new `parser::text_dump` module parses fixed-width text RIB dumps published by PCH (daily routing table snapshots) and route-views (`oix-full-snapshot-*.bz2`) into `BgpElem`s. Column offsets are derived from the table header so blank numeric columns (Metric, LocPrf, Weight) stay distinct from AS-path data; multipath continuation lines and wrapped prefixes (including IPv6) are supported. Route-views dumps without the `BGP table version` / `local AS` preamble parse with sentinel peer identity (`0.0.0.0` / AS0) ([#321](https://github.com/bgpkit/bgpkit-parser/pull/321)). Also provides `detect_text_dump` for format sniffing and `infer_timestamp_from_path` for PCH (`YYYY.MM.DD`) and route-views (`YYYY-MM-DD-HHMM`) file-name timestamps. Ported from monocle ([#143](https://github.com/bgpkit/monocle/pull/143), [#146](https://github.com/bgpkit/monocle/pull/146)).

#### Protocol support

* **Early RIPE RIS MRT support** ([#316](https://github.com/bgpkit/bgpkit-parser/pull/316)): Parse deprecated MRT Type 5 BGP OPEN, UPDATE, NOTIFY, KEEPALIVE, and STATE_CHANGE records, along with historical TABLE_DUMP v1 records that batch multiple entries and declare their physical length four bytes short. Record iteration preserves each physical TABLE_DUMP batch while element, update, and route iteration expands its entries.
* **RFC 5543 Traffic Engineering attribute** ([#322](https://github.com/bgpkit/bgpkit-parser/pull/322)): Typed parsing and encoding for the BGP Traffic Engineering attribute (type 24) ([#290](https://github.com/bgpkit/bgpkit-parser/issues/290)). Exposes the Switching Capability, Encoding, Reserved, and eight Maximum LSP Bandwidth fields (IEEE-754), and retains switching-capability-specific information as raw bytes with wire-faithful round-trip.
* **RFC 2918 ROUTE-REFRESH messages** ([#326](https://github.com/bgpkit/bgpkit-parser/pull/326)): Parse and encode BGP ROUTE-REFRESH messages (type 5) found in RIS BGP4MP update archives. AFI and SAFI are kept as raw integers so refreshes for address families outside the typed enums still round-trip byte-for-byte; the reserved byte is exposed as the RFC 7313 message subtype and trailing ORF data (RFC 5291) is retained raw. ROUTE-REFRESH records yield no elements. RFC 7313 Section 5 findings — an unknown message subtype, or a BoRR/EoRR message whose body is not exactly 4 bytes — surface as new `BgpValidationWarning` variants (`UnknownRouteRefreshSubtype`, `InvalidRouteRefreshLength`) through `BgpRouteRefreshMessage::validation_warnings()` and the diagnostic iterator, while the message itself is retained.
* **RFC 10005 Link Bandwidth Extended Community** ([#319](https://github.com/bgpkit/bgpkit-parser/pull/319)): Typed parsing and encoding for the BGP Link Bandwidth Extended Community in both transitive (`0x00`) and non-transitive (`0x40`) forms ([#299](https://github.com/bgpkit/bgpkit-parser/issues/299)). Exposes the Global Administrator, bandwidth in bytes per second, and transitivity, and preserves the wire type on encode.
* **Updated `bgpkit-broker` dependency from 0.11 to 0.12** ([#318](https://github.com/bgpkit/bgpkit-parser/pull/318)).
* **Fixed standalone `cli` feature**: `cargo build --no-default-features --features cli` now compiles; the CLI binary was previously broken in that combination because `BgpkitParser::new`/`new_cached` require `oneio` (broken since at least v0.18.0, and not covered by any CI feature combination). TLS backend selection is unchanged: standalone `cli` enables `oneio`'s plain-HTTP reader, and `cli,rustls` / `cli,native-tls` select a backend additively as before.

#### Test data

* **Historical RIPE regression fixtures** ([#316](https://github.com/bgpkit/bgpkit-parser/pull/316)): Added original RRC00 update and bview gzip files from 1999 and January 2000 as repository-only, offline integration fixtures.
* **PacketLife ORF capture fixture** ([#326](https://github.com/bgpkit/bgpkit-parser/pull/326)): Added the PacketLife.net "bgp orf prefix advertisement" capture (via <https://github.com/epiecs/packetlife-backup>) as a repository-only fixture exercising ROUTE-REFRESH with RFC 5291 ORF payload bytes extracted from the pcapng TCP stream.
* **Opt-in MRT framing recovery** ([#325](https://github.com/bgpkit/bgpkit-parser/pull/325)): Added `into_recovering_record_iter`, `into_recovering_elem_iter`, and CLI `--recover` support for salvaging records after damaged MRT framing. Recovery validates a three-record chain, uses exact embedded BGP headers as BGP4MP anchors, and reports every skipped decompressed byte range as a typed gap event. A record of any MRT type whose framing is intact but whose body fails to parse is skipped exactly (`AlignedRecordChain` evidence) when intact records follow its declared boundary, and damage extending to the end of the stream — e.g. a truncated final record — is reported as a terminal gap (`EndOfStream` evidence) instead of an error. Text-dump parsers, which have no MRT record representation, yield an explicit `Unsupported` error.

#### Examples

* **Diagnostic MRT iterator example** ([#324](https://github.com/bgpkit/bgpkit-parser/pull/324)): Added `examples/diagnostic_iterator.rs` to classify clean records, RFC 7606 validation findings, and fatal parse errors while exporting raw MRT bytes for each finding.
* **Resumable HTTP reader example** ([#323](https://github.com/bgpkit/bgpkit-parser/pull/323)): Added `examples/resumable_http.rs` to parse a remote MRT file with `new_resumable_http` and report unrecoverable read failures.

### Fixed

* **Fallible MRT error bytes** ([#315](https://github.com/bgpkit/bgpkit-parser/pull/315)): Header, oversized-record, partial-body, and route-iterator failures now retain all consumed record bytes. Default/raw iteration only writes `mrt_core_dump` when explicitly enabled, and raw error skipping no longer recurses.
* **Silent truncation on encode eliminated** ([#313](https://github.com/bgpkit/bgpkit-parser/issues/313)): AS_PATH segments with >255 ASes, attribute values exceeding their (extended or non-extended) length field, TLV values in Tunnel Encapsulation / BGP-LS / SFP / BFD Discriminator / Prefix-SID / BIER attributes, RIB entry counts, peer counts, view names, and BGP message total lengths now return `EncodingError` instead of writing corrupt length fields.
* **FlowSpec NLRI length bound**: the wire length field is 12-bit (RFC 8955); NLRI data of 4096..=65535 bytes previously passed an unchecked `u16` cast and encoded a corrupt length byte. It is now rejected with `ValueTooLarge`.
* **MP_REACH/MP_UNREACH encoding errors are no longer swallowed**: labeled-NLRI failures previously logged a warning and emitted a zero-length (RFC-invalid) attribute value; they now propagate as `EncodingError`.
* **FlowSpec NLRI entries are now encoded**: `Nlri::flowspec_nlris` was previously silently dropped when encoding MP_REACH/MP_UNREACH attributes.
* **Peer index aliasing**: `PeerIndexTable::add_peer` previously wrapped the peer id at 65,536 peers, silently attributing routes to the wrong peer; it now returns an error and leaves the table unmodified.
* **BGP OPEN parameter type 255 rejected**: RFC 9072 reserves type 255 as the extended-length marker; encoding it as a real parameter produced output that round-tripped to a structurally different message.
* **BGP OPEN optional-parameter encoding**: Encode the Optional Parameters Length as the total byte length required by RFC 4271 instead of the number of parameters. OPEN messages now also use the extended length format from RFC 9072 when requested or required.
* **Historical Quagga state changes**: Parse BGP4MP state-change records containing Quagga's `Clearing` (7) and `Deleted` (8) FSM states instead of logging an error and dropping the MRT record.
* **CLI broken-pipe exit status** ([#325](https://github.com/bgpkit/bgpkit-parser/pull/325)): the CLI now exits 0 when its stdout consumer closes the pipe early (e.g. `bgpkit-parser updates.gz | head`), matching Unix convention; previous releases exited 1. Other write errors still exit 1.

### Contributors

* @ties — fallible encoding and MRT error-handling overhaul ([#312](https://github.com/bgpkit/bgpkit-parser/pull/312), [#315](https://github.com/bgpkit/bgpkit-parser/pull/315)), early RIPE RIS MRT support ([#316](https://github.com/bgpkit/bgpkit-parser/pull/316)), historical Quagga BGP states ([#317](https://github.com/bgpkit/bgpkit-parser/pull/317)), recovering parser ([#325](https://github.com/bgpkit/bgpkit-parser/pull/325)), ROUTE-REFRESH parsing ([#326](https://github.com/bgpkit/bgpkit-parser/pull/326))
* @downwithbgp — RFC 10005 Link Bandwidth Extended Community support ([#319](https://github.com/bgpkit/bgpkit-parser/pull/319)), RFC 5543 Traffic Engineering attribute support ([#322](https://github.com/bgpkit/bgpkit-parser/pull/322))
* @digizeph — unified MRT/text-dump parser API ([#321](https://github.com/bgpkit/bgpkit-parser/pull/321)), resumable HTTP parser ([#323](https://github.com/bgpkit/bgpkit-parser/pull/323)), diagnostic MRT iterator ([#324](https://github.com/bgpkit/bgpkit-parser/pull/324))

## v0.19.0 - 2026-07-28

### Breaking changes

* **`BgpValidationWarning` is now `#[non_exhaustive]`**: Exhaustive `match` on this enum must add a `_` arm. This allows new warning variants to be added in future minor releases without breaking downstream matches.

### Added

* **Extended element filtering**: Added `Filter` variants for nine previously unfilterable `BgpElem` fields: `only_to_customer` (`otc`), `next_hop`, `origin`, `local_pref`, `med`, `atomic`, `aggr_asn`, `aggr_ip`, and `peer_bgp_id`. Each optional field also supports presence filtering via the `*` wildcard — e.g. `otc=*` matches elements that carry an OTC value, `otc=!*` matches elements without one. ([#306](https://github.com/bgpkit/bgpkit-parser/issues/306))
* **RFC 7606 non-fatal NLRI parsing**: Malformed NLRI fields (withdrawn or announced) no longer cause the entire BGP UPDATE message to be discarded. Instead, the parser returns the UPDATE with partial prefix data and records a `BgpValidationWarning::MalformedNlri` warning containing the raw NLRI bytes, enabling callers to emulate RFC 7606 treat-as-withdrawal semantics. Attribute framing errors (truncated length fields, inconsistent data) remain fatal. ([#303](https://github.com/bgpkit/bgpkit-parser/issues/303))
* **Treat-as-withdrawal example**: Added `examples/treat_as_withdrawal.rs` demonstrating how to scan MRT files for RFC 7606 validation issues, classify them by error-handling category (attribute discard vs. treat-as-withdrawal), and extract raw malformed NLRI bytes.
* **MRT attribute code counter example**: Added `examples/count_attributes.rs`, which reports every parsed BGP path-attribute wire code in a local or remote MRT file, including raw-retained unsupported, deprecated, and unassigned attributes.
* **RTR PDU fuzzer**: Added `fuzz_rtr` fuzz target for RPKI RTR PDU parsing. ([#308](https://github.com/bgpkit/bgpkit-parser/pull/308))

### Fixed

* **Raw bytes preserved on MRT body-parse failures**: `parse_mrt_record` now attaches the original MRT record bytes to `ParserErrorWithBytes.bytes` when the message body fails to parse, enabling forensic analysis and record export. Previously `bytes` was always `None` for body-level failures. ([#303](https://github.com/bgpkit/bgpkit-parser/issues/303))
* **FlowSpec prefix parsing OOB**: Reject FlowSpec prefix lengths > 128 before copying address bytes, preventing an out-of-bounds panic on the fixed 16-byte IPv6 buffer. ([#308](https://github.com/bgpkit/bgpkit-parser/pull/308))
* **RTR Error Report oversized text panic**: Validate the declared `error_text_len` fits within the PDU before slicing, preventing an out-of-bounds panic from a crafted length field. The `encap_pdu_len` check was also switched to subtraction to avoid `usize` overflow on 32-bit targets. ([#308](https://github.com/bgpkit/bgpkit-parser/pull/308))
* **RTR PDU memory-exhaustion DoS**: Cap RTR PDU allocations at `RTR_MAX_ERROR_REPORT_LEN` (~128 KiB) before allocating, so a crafted `length` header cannot drive a multi-gigabyte allocation. ([#308](https://github.com/bgpkit/bgpkit-parser/pull/308))
* **BGP4MP Link-State AFI rejection**: Reject `Afi::LinkState` in BGP4MP envelopes (Message, StateChange, route parsing), which previously fell through to an incorrect IPv4-format assumption. ([#308](https://github.com/bgpkit/bgpkit-parser/pull/308))
* **BGP4MP payload length underflow**: Switched `bgp4mp_message_payload_len` to saturating subtraction and made it fallible, preventing underflow on truncated/inconsistent records. ([#308](https://github.com/bgpkit/bgpkit-parser/pull/308))
* **OpenBMP admin-id clamp**: Removed the 255-byte clamp on `admin_id` length in OpenBMP header parsing; the declared length is now consumed in full to avoid misparsing subsequent fields. ([#308](https://github.com/bgpkit/bgpkit-parser/pull/308))
* **AS path allocation overflow guard**: Validate ASN byte count via `checked_mul` before allocating in `read_asns`, preventing overflow-driven pre-allocation on 32-bit targets from a crafted count. ([#308](https://github.com/bgpkit/bgpkit-parser/pull/308))

### Changed

* **NLRI parse errors are now non-fatal**: `parse_bgp_update_message` previously returned `Err` on any malformed NLRI byte, discarding all attributes and partially-parsed prefixes. It now returns `Ok` with partial data and a `BgpValidationWarning::MalformedNlri`. This is the correct RFC 7606 behavior — callers should check `attributes.validation_warnings()` if they need to distinguish clean updates from partially-recovered ones.
* **Examples documentation**: Expanded `examples/README.md` to index all maintained Rust, standalone, and WebAssembly examples. Refreshed standalone example instructions, corrected the RIB entry age study path, and made selected archive examples accept input sources or archive months.
* **Dependency: oneio updated from 0.23 to 0.24**: Brings S3 multipart upload retry with exponential backoff, `ONEIO_S3_MAX_RETRIES` / `ONEIO_S3_RETRY_BACKOFF_MS` env vars, per-request upload timeout, and zstd compression support (`.zst` suffix). ([#305](https://github.com/bgpkit/bgpkit-parser/pull/305))

## v0.18.0 - 2026-07-02

### Breaking changes

* **`AttrRaw` fields changed**: `attr_type: AttrType` replaced with `code: u8`. Use `.attr_type()` to get the `AttrType` back. `bytes` changed from `Vec<u8>` to `Bytes`.
* **`AttrType::CLUSTER_ID` removed**: Code 13 is the deprecated `RCID_PATH / CLUSTER_ID` per IANA registry and is now retained as `AttributeValue::Deprecated`.
* **`AttributeValue` gains new variants**: `Raw(AttrRaw)`, `BfdDiscriminator(...)`, `BgpPrefixSid(...)`, `Bier(...)`, `Sfp(...)`. Downstream exhaustive matches must handle these.
* **`AigpTlv.value` changed**: From `Vec<u8>` to `Bytes`.
* **No more silent attribute loss**: Known-but-unsupported attributes that were previously dropped are now retained as `AttributeValue::Raw(AttrRaw)`. If your code expected these to be absent, it may now see them.

### New features

* **RIS Live raw message parsing**: Added `parse_ris_live_message_raw()` and `parse_ris_live_message_json()` so users can opt into RIS Live `socketOptions.includeRaw` and parse original BGP wire messages instead of only RIS Live's reduced JSON attribute projection. Raw parsing now validates the full RIS Live `ris_message` envelope and expects standard `id`/`host` fields.
* **RIS Live subscription helpers**: Re-exported `RisSubscribe`, `RisSubscribeType`, and `RisLiveClientMessage` from the crate root, making it easier to request `includeRaw` in examples and downstream code.
* **RIS Live examples**: Updated the synchronous WebSocket example to demonstrate `includeRaw` + raw BGP parsing; kept the async example on JSON-field parsing with comments showing how to opt into raw parsing.
* **Raw attribute retention**: Known BGP path attributes without semantic parsing are no longer silently dropped. They are retained as `AttributeValue::Raw(AttrRaw)` with their original wire code and bytes, enabling faithful re-encoding.
* **Deprecated code point handling**: Removed `AttrType::CLUSTER_ID = 13` (deprecated per IANA); code 13 is now retained as `Deprecated(AttrRaw)`. Added `is_deprecated_attr_type()` helper.
* **`AttrType::BIER` added**: Code 41 (RFC 9793) added to the enum.
* **Typed parser failure fallback**: If a typed attribute parser fails, the original bytes are retained as `AttributeValue::Raw` instead of being dropped. A validation warning is still recorded.
* **Serialization**: Added `serde` feature to `bytes` dependency so `AttrRaw` (with `Bytes`) can be serialized.

### New attribute parsers

* **RFC 7311 — AIGP (code 26)**: Parses AIGP TLVs, preserves unknown TLVs, supports round-trip encoding. Exposes `accumulated_metric()` helper.
* **RFC 9015 — SFP attribute (code 37)**: Parses SFP TLVs with 1-octet type and 2-octet length. Preserves unknown TLVs.
* **RFC 9026 — BFD Discriminator (code 38)**: Parses mode, discriminator, and optional 1-octet TLVs. Preserves unknown optional TLVs.
* **RFC 8669 — BGP Prefix-SID (code 40)**: Parses Prefix-SID TLVs with 1-octet type and 2-octet length. Preserves unknown TLVs.
* **RFC 9793 — BIER (code 41)**: Parses BIER TLVs with 2-octet type and 2-octet length. Preserves unknown TLVs.

### Added

* `AttributeValue::Raw(AttrRaw)` — for known but undecoded attributes.
* `AttrRaw { code: u8, bytes: Bytes }` — stores wire code and raw value bytes.
* `AttributeValue::attr_code()` — returns the raw wire attribute type code as `u8`.
* `AttrRaw::attr_type()` — convenience conversion to `AttrType`.
* Model structs: `BfdDiscriminatorAttribute`, `BgpPrefixSidAttribute`, `BierAttribute`, `SfpAttribute`.
* Raw TLV helper types: `RawTlv8`, `RawTlv8Ext`, `RawTlv16`.
* `examples/raw_attributes.rs` — demonstrates inspecting raw/deprecated/unknown attributes.

### Fixed

* Code 13 (`RCID_PATH / CLUSTER_ID`) no longer maps to an active `AttrType` variant; correctly handled as deprecated.
* Known but unsupported attributes (codes 0, 22, 24, 27, 33, 128) are now retained as `Raw` instead of dropped.
* Malformed typed attributes retain their original bytes as `Raw` after recording a validation warning.

## v0.17.0 - 2026-05-24

### New features

* **Minimal route-level parser**: Added `BgpRouteElem` and `into_route_iter()` / `into_fallible_route_iter()` for fast scans when only prefix, AS path, peer metadata, and timestamp are needed (thanks @ties for the contribution).
  - `BgpRouteElem` struct with `Option<Arc<AsPath>>` — shares the same parsed AS path across all announced prefixes from a single BGP UPDATE via `Arc`
  - `RouteIterator` and `FallibleRouteIterator` for MRT records (BGP4MP, TableDump v1/v2, IPv4/IPv6, add-path)
  - Filter support shared via `RouteFilterView` trait: `origin_asn`, `prefix`, `peer_ip`, `peer_asn`, `type`, `ts_start`/`ts_end`, `as_path`, `ip_version` all match identically to `BgpElem`
  - Community filters fail-closed (return no match) since communities are not parsed at the route level
  - Trait parity with `BgpElem`: `Display` (PSV-style), `Eq`, `PartialOrd`, `Ord` all implemented
  - Performance: ~10-15% faster on updates files, ~50-70% faster on RIB dumps
  - Added `examples/route_level_parsing.rs` demonstrating performance comparison

* **RFC 3107/8277 MPLS Labeled NLRI support**: Added parsing and encoding for BGP MPLS Labeled NLRI (SAFI 4) (thanks @ties for the contribution).
  Note: RFC 8277 obsoletes RFC 3107; both are supported for compatibility:
  - New `MplsLabel` type with label value, TC, S-bit, and TTL
  - `LabeledNetworkPrefix` combining prefix with label stack (`SmallVec<[MplsLabel; 2]>`)
  - `LabeledNlriConfig` for configurable parsing modes; default is MultiLabel (handles both single and stacked labels)
  - `Safi::MplsLabel = 4` added to SAFI enum
  - `Nlri` struct (inner type of `MpReachNlri`/`MpUnreachNlri`) updated with `labeled_prefixes` field for MPLS announcements
  - Error variants for labeled NLRI parsing failures

### Performance improvements

* **Route-level parsing**: Selective attribute parsing skips communities, MED, next-hop, local-pref, and other attributes not needed for route identity. Combined with `Arc<AsPath>` sharing across prefixes from the same message, this yields ~10-15% faster updates parsing and ~50-70% faster RIB dump parsing.

* **AS Path memory optimization**: Reduced allocations for common cases using `smallvec` (thanks @ties for the contribution):
  - `AsPath::segments`: Uses `SmallVec<[AsPathSegment; 1]>` — 99.99% of routes have exactly 1 segment (zero-allocation coverage)
  - `AsPathSegment` variants: Uses `SmallVec<[Asn; 6]>` — 90.85% of segments have ≤6 ASNs (zero-allocation coverage)
  - Based on RIB analysis of 200K records from route-views2 (3.29M segments analyzed)

### Breaking changes

* **`Nlri` struct**: Added `labeled_prefixes: Option<Vec<LabeledNetworkPrefix>>` field.
  This field is `None` for all non-MPLS routes (SAFI ≠ 4) and is populated only when
  `safi == Safi::MplsLabel`. If you pattern-match or destructure `Nlri`, add `..` or
  handle the new field. No behavior change for existing IPv4/IPv6 unicast parsing.

### Fixed

* **RFC 4760 mandatory attribute validation**: Fixed validation to properly handle multiprotocol BGP (MP-BGP) conditional mandatory attributes (thanks @ties for the contribution):
  - Pure withdrawals (no announcements): no mandatory attributes required
  - MP_REACH_NLRI only: ORIGIN and AS_PATH required, NEXT_HOP not required (embedded in MP_REACH_NLRI)
  - IPv4 NLRI: ORIGIN, AS_PATH, and NEXT_HOP all required
  - Mixed (IPv4 NLRI + MP_REACH_NLRI): ORIGIN, AS_PATH required; NEXT_HOP required because IPv4 NLRI is present

### Added

* **`AttributeValidationState`**: Extracted reusable validation struct from `parse_attributes()` so that both full attribute parsing and route-level parsing share identical RFC 7606 / RFC 4271 validation logic.

* **`RouteFilterView` trait**: New internal trait that enables sharing filter matching logic between `BgpElem` and `BgpRouteElem`. Community filters return `false` for route elements since communities are not parsed.

* **`Attributes::check_mandatory_attributes()`**: New method to validate mandatory attributes with proper NLRI context awareness. Must be called after NLRI parsing to correctly determine requirements.
* **`Attributes::attr_mask`**: Internal `[u64; 4]` bitmask field for O(1) attribute presence tracking (32 bytes vs 256 bytes for `[bool; 256]`)
* **`serde` feature**: Enabled `serde/rc` for `Arc<AsPath>` serialization support in `BgpRouteElem` when the `serde` feature is active.

* **BMP RFC 9515, 9736, 9972 support**:
  - RFC 9972: Added 26 new `StatType` variants for advanced Adj-RIB-In/Adj-RIB-Out monitoring statistics (types 18–43)
  - RFC 9736: Separated Peer Up TLV namespace from Initiation TLVs; both enums now use `FromPrimitive` with catch-all `Unknown(u16)` for forward compatibility with unassigned types
  - RFC 9515: Documentation-only update (registration procedures changed to "First Come First Served")
* **Integration tests**: Added `tests/test_bgp_update_validation.rs` with comprehensive scenario coverage for all validation cases
* **Example `examples/parse_bmp_mpls.rs`**: Demonstrates extracting MPLS-labeled NLRI from BMP Route Monitoring messages, showing how to access label stack information via `MpReachNlri` attribute

### Changed

* **`parse_attributes()`**: Removed inline mandatory attribute validation; validation now performed by callers via `Attributes::check_mandatory_attributes()` after NLRI context is known
* **`Attributes::has_attr()`**: Now O(1) via bitmask lookup instead of O(n) vector scan
* **`Attributes` Debug impl**: Changed from derived to manual implementation (excludes internal `attr_mask` field)
* **All `Attributes` constructors**: Updated to compute and populate `attr_mask` from `inner` vector

## v0.16.0 - 2026-04-07

### Breaking changes

* **`BgpOpenMessage::sender_ip` renamed to `bgp_identifier`**: The field type remains `Ipv4Addr` (aliased as `BgpIdentifier`), but the name now correctly reflects RFC 4271 terminology — this is the BGP Identifier, not necessarily the sender's IP address.

### Security improvements

* **AS_PATH segment count validation**: Added bounds check to prevent buffer over-read when parsing AS_PATH segments. Validates that `count * asn_len.bytes()` does not exceed remaining buffer size (CWE-126).
* **BGP message length underflow protection**: Added saturating arithmetic to prevent integer underflow when calculating message length (CWE-191).
* **NLRI prefix length validation**: Enforce maximum prefix lengths (32 bits for IPv4, 128 bits for IPv6) immediately after reading length byte (CWE-20).
* **BGP marker RFC 4271 compliance**: Fixed marker encoding to use 16 bytes of 0xFF as required by RFC 4271. Added validation on parse with warning for non-compliant markers.
* **Communities divisibility validation**: Validate that Communities (4 bytes), Extended Communities (8 bytes), and Large Communities (12 bytes) attribute lengths are properly divisible by their respective sizes.
* **FlowSpec traffic rate validation**: Added NaN and infinity checks for FlowSpec Traffic Rate extended communities to prevent undefined behavior in downstream calculations.
* **FlowSpec DSCP byte offset**: Corrected Traffic Marking extended community parsing per RFC 5575 (DSCP at proper byte offset).
* **Production code safety**: Replaced `assert_eq!` with `debug_assert_eq!` in production parsing code to prevent panics on malformed input.
* **Timestamp overflow handling**: Fixed timestamp truncation for values beyond 2106 (u32::MAX) using proper bounds checking.
* **Encoding truncation checks**: Added overflow warnings for `as u8`/`as u16` casts in encoding functions.
* **IPv4 enforcement for AGGREGATOR/ORIGINATOR_ID**: Encoders now reject IPv6 addresses for these attributes (BGP specifications require IPv4 only).

### New features

* **WebAssembly (WASM) support (experimental)**: New `wasm` feature flag compiles the BMP/BGP/MRT parsing core to WebAssembly for use in JavaScript environments. Published as [`@bgpkit/parser`](https://www.npmjs.com/package/@bgpkit/parser) on npm with support for Node.js (CommonJS), bundlers (ES modules), and browsers/workers (ES modules with manual init). This feature is experimental and the API may change in future releases.
  - Core parsing functions (all platforms):
    - `parseOpenBmpMessage(data)`: parses OpenBMP-wrapped BMP frames (e.g. RouteViews Kafka stream)
    - `parseBmpMessage(data, timestamp)`: parses raw BMP frames (without an OpenBMP header)
    - `parseBgpUpdate(data)`: parses a single BGP UPDATE message into `BgpElem[]`
    - `parseMrtRecords(data)`: streaming generator that yields MRT records one at a time from a decompressed buffer
    - `parseMrtRecord(data)` / `resetMrtParser()`: low-level MRT record parsing
  - Node.js I/O helpers:
    - `streamMrtFrom(pathOrUrl)`: fetch, decompress (gz/bz2), and stream-parse MRT records from a URL or local file
    - `openMrt(pathOrUrl)`: fetch and decompress MRT data into a `Buffer`
  - Supports gzip (RIPE RIS) and bzip2 (RouteViews, requires optional `seek-bzip` dependency) compression
  - Multi-target build script (`src/wasm/build.sh`) produces nodejs, bundler, and web targets in a single npm package
  - JS wrapper handles JSON deserialization; TypeScript types included
  - Node.js examples in `examples/wasm/`: Kafka OpenBMP stream consumer and MRT file parser
  - Browser-based MRT explorer demo: [mrt-explorer.labs.bgpkit.com](https://mrt-explorer.labs.bgpkit.com/)

* **`BgpElem::peer_bgp_id` field**: `BgpElem` now exposes an optional `peer_bgp_id: Option<BgpIdentifier>` containing the peer's BGP Identifier (Router ID) when available. Populated from the PEER_INDEX_TABLE in TableDumpV2/RIB records; `None` for BGP4MP records.

* **`with_filters` and `add_filters` methods**: Added new methods to `BgpkitParser` for passing pre-built `Vec<Filter>` directly, addressing issue #271.
  - `with_filters(filters: &[Filter])` - replaces all existing filters with the provided slice; clones internally so no manual clone needed
  - `add_filters(filters: &[Filter])` - extends existing filters with the provided slice
  - Both methods enable building filter specifications independently and reusing them across multiple parsers without string parsing overhead
  - Added rust documentation to `add_filter` method with complete list of available filter types

  Example:
  ```rust
  use bgpkit_parser::BgpkitParser;
  use bgpkit_parser::parser::Filter;

  let filters = vec![
      Filter::new("peer_ip", "185.1.8.65").unwrap(),
      Filter::new("type", "w").unwrap(),
  ];

  // Reuse across multiple parsers
  let parser1 = BgpkitParser::new(url1).unwrap().with_filters(&filters);
  let parser2 = BgpkitParser::new(url2).unwrap().with_filters(&filters);
  ```

* **Immutable Elementor API**: New methods enable parallel processing of MRT records
  - `Elementor::with_peer_table(peer_table)` creates a pre-initialized Elementor
  - `Elementor::record_to_elems_iter(&self, record)` returns a lazy iterator without requiring `&mut self`
  - `BgpkitParser::into_elementor_and_raw_record_iter()` returns `(Elementor, iterator)` with PeerIndexTable pre-extracted
  - `BgpkitParser::into_elementor_and_record_iter()` returns `(Elementor, iterator)` with PeerIndexTable pre-extracted
  - New `RecordElemIter` and `BgpUpdateElemIter` types for lazy element iteration
  - New `ElemError` type for explicit error handling
  - Parallel processing example demonstrating multi-threaded parsing with significant speedup

### Performance improvements

* **Memory usage reduction (61% improvement)**: Optimized memory allocation patterns resulting in significant peak memory reduction:
  - **NLRI Add-Path clone-free parsing**: Replaced input buffer cloning with speculative byte-slice parsing. The new `try_parse_prefix` function parses from a byte slice without consuming, returning `(prefix, bytes_consumed)`. The `read_nlri_prefix` method is now a thin wrapper that calls `try_parse_prefix` and advances the cursor. This eliminates the expensive `input.clone()` operation while maintaining correct Add-Path heuristic retry behavior.
  - **Attribute vector pre-allocation**: Estimate capacity from data size (`remaining / 3` bytes per attribute) instead of fixed 20, reducing reallocations for BGP messages with many attributes.
  - **RIS Live vector pre-allocation**: Calculate capacity from announcements + withdrawals counts before allocation, preventing growth reallocations.
  - **Measured improvement**: Peak memory reduced from 2,037 MB to 789 MB (61.3% reduction) when parsing full BGP table dump (RouteViews LINX RIB, 151MB compressed).
  - **Code quality**: Single implementation of prefix parsing logic in `try_parse_prefix`, eliminating duplication with `read_nlri_prefix`.

* Use zerocopy for MRT header parsing
  - Replaced manual byte parsing with zerocopy's `FromBytes` trait for `RawMrtCommonHeader` and `RawMrtEtCommonHeader`
  - Reduces bounds checking overhead by using compile-time verified struct layouts
  - Added compile-time assertions to ensure header sizes match wire format (12 bytes standard, 16 bytes ET)
  - Encoding now uses zerocopy's `IntoBytes` trait for efficient byte conversion
* Use zerocopy for BGP OPEN message and capability parsing
  - `RawBgpOpenHeader` (10 bytes), `RawMultiprotocolExtensions` (4 bytes), and `RawFourOctetAs` (4 bytes) use zerocopy struct layouts
  - Replaces sequential cursor reads with single bounds-checked struct references

### Code improvements

* **Enhanced warning messages**: Added context to 14 warning messages across BGP, BMP, and MRT parsers to help identify which parsing stage encountered an issue. Also fixed typo in NLRI warning ("NRLI" → "NLRI").
* **Codecov configuration**: Added `require_base: true` to ensure Codecov only posts coverage reports when a valid base commit coverage exists, preventing comparisons against outdated baselines.

### Bug fixes

* **WASM `only_to_customer` serialization**: Added test to verify that messages without the OTC (Only To Customer) attribute correctly serialize `only_to_customer` as `null` (not `0`) in JSON output. This ensures JavaScript consumers can properly distinguish between "no OTC attribute" (`null`) and "OTC with AS 0" (`0`).
* **OTC attribute on withdrawal messages**: Withdrawal elements no longer inherit the `only_to_customer` value from their associated UPDATE message. Since the OTC attribute (RFC 9234) is used for route leak detection on route advertisements, it is not semantically meaningful for withdrawals. Withdrawal elements now correctly have `only_to_customer: null`.
* Fix `Attributes::from_iter` for `AttributeValue` to apply default BGP attribute flags instead of empty flags
  - Prevents malformed encoding for well-known mandatory attributes such as `ORIGIN` and `AS_PATH`
* Preserve add-path `path_id` when encoding TABLE_DUMP_V2 RIB entries and emit add-path RIB subtypes from `MrtRibEncoder` when entries carry path IDs
* Encode BGP4MP ASNs using the subtype-selected ASN width and always refresh MRT header lengths during record encoding

### Testing

* Added benchmarks for `into_raw_record_iter` for both updates and RIB dumps

## v0.15.0 - 2026-01-28

### Breaking changes

* **Negative Filter Syntax Change**: Negative filters now use value-based negation instead of type-based negation
  - Old syntax (v0.14.0): `.add_filter("!origin_asn", "13335")` - **no longer supported**
  - New syntax: `.add_filter("origin_asn", "!13335")` - prefix the value with `!`
  - For multi-value filters, prefix each value: `.add_filter("origin_asns", "!13335,!15169")`
  - Mixing positive and negative values in the same filter is not allowed and will return an error
  - CLI syntax remains the same: `--filter "origin_asn!=13335"` (internally converted to value-based negation)

### New features

* **OR Logic Filters**: New filter types that accept comma-separated values with OR logic
  - `origin_asns`: Match elements from ANY of the specified origin ASNs
  - `prefixes`: Match elements for ANY of the specified prefixes (also supports `prefixes_super`, `prefixes_sub`, `prefixes_super_sub`)
  - `peer_asns`: Match elements from ANY of the specified peer ASNs
  - `peer_ips`: Now validates input and requires at least one IP address
  - Example: `.add_filter("origin_asns", "13335,15169,8075")` matches elements from Cloudflare, Google, or Microsoft
  - All multi-value filters support negation with `!` prefix on each value
  - New example `multiple_filters_or_logic.rs` demonstrating OR logic and negative filters

## v0.14.0 - 2025-12-22

### New features

* **Negative Filter Support**: Most filters now support negation by prefixing the filter type with `!`
  - `!origin_asn`: Match elements where origin AS is NOT the specified value
  - `!prefix`: Match elements where prefix is NOT the specified value
  - `!peer_ip`, `!peer_asn`, `!type`, `!as_path`, `!community`, `!ip_version`: All support negation
  - Note: Timestamp filters (`ts_start`, `ts_end`) do not support negation
  - Example: `.add_filter("!origin_asn", "13335")` matches all elements NOT from AS 13335
  - New `Filter::Negated(Box<Filter>)` variant wraps any filter to invert its match result
  - **CLI**: New `--filter` / `-f` option supports both positive and negative filter expressions
    - Positive: `--filter "origin_asn=13335"`
    - Negative: `--filter "origin_asn!=13335"`
    - Can be used multiple times: `--filter "peer_ip!=192.168.1.1" --filter "type!=w"`

* **RPKI RTR Protocol Support**: Add full support for the RPKI-to-Router (RTR) protocol
  - New `models::rpki::rtr` module with all PDU types: SerialNotify, SerialQuery, ResetQuery, CacheResponse, IPv4Prefix, IPv6Prefix, EndOfData, CacheReset, RouterKey, ErrorReport
  - New `parser::rpki::rtr` module with parsing (`parse_rtr_pdu`, `read_rtr_pdu`) and encoding (`RtrEncode` trait)
  - Support for both RTR v0 ([RFC 6810](https://datatracker.ietf.org/doc/html/rfc6810)) and v1 ([RFC 8210](https://datatracker.ietf.org/doc/html/rfc8210))
  - Comprehensive error handling with `RtrError` enum
  - New example `rtr_client.rs` demonstrating RTR client implementation with ROA fetching and route validation

## v0.13.0 - 2025-12-07

### Breaking changes

* **`RawMrtRecord` field renamed**: `raw_bytes` is now `message_bytes` to clarify it contains only the message body
  - Added new `header_bytes` field containing the raw header bytes as read from the wire
  - The `raw_bytes()` method now returns complete MRT record bytes (header + body) without re-encoding

### New features

* Add MRT record debugging and raw bytes export capabilities
  - `RawMrtRecord` now stores both `header_bytes` and `message_bytes` to enable exact byte-for-byte export without re-encoding
  - New methods on `RawMrtRecord`: `raw_bytes()`, `write_raw_bytes()`, `append_raw_bytes()`, `total_bytes_len()`
  - Added `Display` implementations for `MrtRecord`, `CommonHeader`, and `MrtMessage` for human-readable debug output
  - New examples: `mrt_debug.rs` and `extract_problematic_records.rs` demonstrating debug features
* CLI now supports record-level output and multiple output formats
  - New `--level` (`-L`) option: `elems` (default) or `records` to control output granularity
  - New `--format` (`-F`) option: `default`, `json`, `json-pretty`, or `psv`
  - Record-level output with `--level records` outputs MRT records instead of per-prefix elements
  - JSON output for records provides full structured data for debugging
* Add `UpdateIterator` and `FallibleUpdateIterator` for iterating over BGP announcements ([#250](https://github.com/bgpkit/bgpkit-parser/issues/250))
  - New `MrtUpdate` enum supporting both BGP4MP UPDATE messages and TableDumpV2 RIB entries
  - `Bgp4MpUpdate` struct for BGP4MP UPDATE messages with metadata (timestamp, peer_ip, peer_asn)
  - `TableDumpV2Entry` struct for RIB dump entries (prefix with multiple RIB entries per peer)
  - `into_update_iter()` and `into_fallible_update_iter()` methods on `BgpkitParser`
  - Middle ground between `MrtRecord` and `BgpElem` for more efficient processing
* Add `update_messages_iter` example demonstrating the new iterator

### Testing and fuzzing

* Add cargo-fuzz harness and initial fuzz targets (mrt_record, bgp_message, parser)
* Add additional fuzz targets (BMP/OpenBMP, RIS Live, attributes, MRT header, NLRI); enable rislive feature for fuzzing

### Bug fixes

* Add bounds checks throughout parsers to avoid overread/advance/split_to panics
* Handle invalid MRT BGP4MP_ET header length gracefully (reject ET records with on-wire length < 4)
* Use originated time instead of MRT header time for TableDumpV2 messages ([#252](https://github.com/bgpkit/bgpkit-parser/pull/252))
  * added a new example study `rib_entries_age_study` demonstrating the difference between dump time and entry originated time

### Tooling and benchmarking

* Add hyperfine benchmarking script for bgpkit-parser

## v0.12.0 - 2025-10-17

### Examples and benchmarking

* Added a new runnable example: `examples/parse_single_file_parallel.rs`.
  * Parses RIB file using thread pool with batching and collecting. Two modes: worker-only parsing (default) or worker
    parsing + element conversion.
  * Includes bottleneck diagnostics, tunable parameters (batch size, workers, etc), benchmarking, and remote file
    downloading.

### Breaking changes

* change `path_id` from `u32` to `Option<u32>` for proper null handling
    * `NetworkPrefix::path_id` field now properly represents absence with `None` instead of using `0`
    * `NetworkPrefix::new()` and `NetworkPrefix::encode()` signatures updated accordingly
    * `RibEntry` now stores `path_id` for TABLE_DUMP_V2 messages with AddPath support
    * fixes issue [#217](https://github.com/bgpkit/bgpkit-parser/issues/217)

### Minumum Supported Rust Version (MSRV)

We now set a minimum supported Rust version (MSRV) of 1.87.0.

### Code improvements

#### New RFCs Supported

* added BGP Flow-Spec parsing support following RFC 8955 and RFC 8956
  * implemented complete Flow-Spec NLRI parsing for IPv4 and IPv6 Flow Specification rules
  * added support for all Flow-Spec component types (destination/source prefix, protocol, ports, ICMP, TCP flags, packet length, DSCP, fragment, flow label)
  * implemented Flow-Spec operator parsing for numeric and bitmask operations with proper semantics
  * added Flow-Spec Extended Communities for Traffic Rate, Traffic Action, Redirect, and Traffic Marking (RFC 8955)
  * created structured data model with `FlowSpecNlri`, `FlowSpecComponent`, and operator types
  * added support for IPv6-specific components including Flow Label and prefix offset encoding
  * includes test coverage with RFC example validation and round-trip encoding/decoding
  * maintains backward compatibility with existing NLRI and Extended Community parsing infrastructure
* added BGP Tunnel Encapsulation attribute parsing support following RFC 9012, RFC 5640, and RFC 8365
  * implemented complete TLV-based parsing system for BGP Tunnel Encapsulation attribute (type 23)
  * added support for all IANA-defined tunnel types (VXLAN, NVGRE, GRE, SR Policy, Geneve, etc.)
  * added support for all sub-TLV types including Color, UDP Destination Port, Tunnel Egress Endpoint, Preference
  * implemented variable-length sub-TLV encoding (1 byte for types 0-127, 2 bytes for types 128-255)
  * added helper methods for common attribute access (color, UDP port, egress endpoint, preference)
  * created structured data model with `TunnelEncapAttribute`, `TunnelEncapTlv`, and `SubTlv` types
  * added comprehensive test coverage with 7 test cases covering parsing, encoding, and error handling
  * maintains full backward compatibility with existing attribute parsing infrastructure
* added MRT geo-location extensions support following RFC 6397
  * implemented GEO_PEER_TABLE subtype (7) parsing and encoding for TABLE_DUMP_V2 format
  * added data structures for collector and peer geo-location information with WGS84 coordinates
  * implemented NaN coordinate support for privacy-protected geo-location data
  * added `GeoPeerTable` and `GeoPeer` data structures with direct float coordinate storage
  * encoding functionality follows consistent parser module pattern with other TABLE_DUMP_V2 types
  * includes test coverage with 8 test cases covering parsing, encoding, round-trip operations, and edge cases
  * maintains backward compatibility with existing TABLE_DUMP_V2 parsing and encoding infrastructure
* added comprehensive BGP Link-State parsing support following RFC 7752 and extensions
  * implemented complete Link-State NLRI parsing for Node, Link, and IPv4/IPv6 Topology Prefix types
  * added Link-State AFI (16388) and SAFI (71, 72) support for BGP-LS and BGP-LS-VPN
  * implemented TLV-based parsing system for Node, Link, and Prefix descriptors and attributes
  * added support for RFC 8571 traffic engineering performance metrics (TLVs 1114-1120)
  * added support for RFC 9085 Segment Routing extensions (TLVs 1170-1172, 1174)
  * added support for RFC 9294 Application-Specific Link Attributes (TLV 1122)
  * created structured data model with helper methods for common attribute access
  * maintains backward compatibility with non-breaking optional field additions
* add support for RFC 8654 Extended Messages
  * updated message length validation to support extended messages up to 65535 bytes
  * resolves parsing errors for large BGP messages (e.g., "invalid BGP message length 4834")
  * implemented BGP Extended Message capability (capability code 6) for parsing and encoding
  * added proper RFC 8654 validation constraints (OPEN and KEEPALIVE messages remain limited to 4096 bytes)
  * added test cases for extended message length validation and capability parsing
* implemented comprehensive BGP capabilities support for all IANA-defined capability codes with RFC support
  * added structured parsing and encoding for 7 major BGP capabilities (RFC2858, RFC2918, RFC4724, RFC6793, RFC7911, RFC8950, RFC9234)
  * implemented `MultiprotocolExtensionsCapability` for AFI/SAFI advertisement per RFC2858
  * implemented `RouteRefreshCapability` for dynamic route refresh support per RFC2918
  * implemented `GracefulRestartCapability` with restart flags and per-AF forwarding state per RFC4724
  * implemented `FourOctetAsCapability` for 4-byte AS number support per RFC6793
  * implemented `AddPathCapability` with send/receive modes for multiple path advertisement per RFC7911
  * implemented `BgpRoleCapability` with Provider/Customer/Peer/RouteServer roles per RFC9234
  * added graceful fallback to raw bytes for unrecognized or parsing-failed capabilities
  * added comprehensive test coverage with 26 test cases covering all implemented capabilities
  * updated `CapabilityValue` enum with 7 new structured capability variants
  * maintains backward compatibility while providing structured access to capability data
* added RFC 8950 support for IPv4 NLRI with IPv6 next-hops
  * extended `Safi` enum with `MplsVpn` (128) and `MulticastVpn` (129) for VPN address families
  * added `RouteDistinguisher` type for VPN next-hop parsing
  * extended `NextHopAddress` enum with `VpnIpv6` and `VpnIpv6LinkLocal` variants
  * updated `parse_mp_next_hop` to handle 24-byte and 48-byte VPN next-hops
  * enables parsing of VPN-IPv4 routes with VPN-IPv6 next-hops per RFC 8950 Section 4
* added RFC 8950 Extended Next Hop capability parsing and encoding
  * implemented `ExtendedNextHopCapability` for BGP OPEN message capability negotiation
  * supports arbitrary AFI/SAFI combinations per RFC 8950 Section 3
  * added structured capability parsing with fallback to raw bytes for compatibility
  * enables BGP speakers to advertise ability to receive cross-protocol next-hops
  * includes comprehensive validation and helper methods for capability querying
* added RFC 9069 validation warnings for BMP Local RIB peer types
  * validates Local RIB peer header requirements including zero-filled peer address and 4-byte ASN encoding
  * validates Local RIB peer up notifications for fabricated OPEN messages and VrTableName TLV presence
  * validates Local RIB route monitoring messages for proper ASN encoding
  * validation warnings logged when BMP messages do not conform to RFC 9069 specifications

#### Performance improvements

* optimized BytesMut buffer allocation patterns for better memory efficiency
    * replaced `BytesMut::with_capacity() + resize()` with `BytesMut::zeroed()` for cleaner initialization
    * added capacity pre-allocation in ASN encoding to avoid reallocations
    * replaced unnecessary BytesMut allocations with direct slice references in MRT header parsing
    * added capacity pre-allocation in MRT record encoding for optimal buffer sizing
    * fixed non-canonical PartialOrd implementation for ASN type to follow Rust idioms

#### Iterator improvements

* added fallible iterator implementations for explicit error handling
    * implemented `FallibleRecordIterator` that returns `Result<MrtRecord, ParserErrorWithBytes>`
    * implemented `FallibleElemIterator` that returns `Result<BgpElem, ParserErrorWithBytes>`
    * added `into_fallible_record_iter()` and `into_fallible_elem_iter()` methods on `BgpkitParser`
    * allows users to handle parsing errors explicitly instead of having them silently skipped
    * maintains full backward compatibility with existing error-skipping iterators
    * reorganized iterator implementations into structured `iters` module with `default` and `fallible` submodules
* added raw MRT record iteration support for record-by-record processing (PR #239)
    * added `RawRecordIterator` accessible via `into_raw_record_iter()` on `BgpkitParser`
    * separated MRT record reading from parsing for clearer error handling and improved throughput
    * moved `RawRecordIterator` into dedicated `iters::raw` module for better organization
    * added raw record parsing to `scan_mrt` example
    * added tests comparing `into_raw_record_iter()` with `record_iter()` behavior
* optimized duplicate BGP attribute detection using a fixed-size boolean array to track seen attributes (PR #239)
    * added boundary test cases for BGP attribute types

### Bug fixes

* fixed TABLE_DUMP_V2 parsing to properly store path_id when AddPath is enabled
    * previously path_id was read but discarded, now properly stored in `RibEntry`
* clarified in-bounds indexing for BGP attribute types when tracking seen attributes (PR #239)
    * index attribute type as `u8` when indexing the seen-attributes array to ensure bounds correctness
* fixed BGP OPEN message optional parameter parsing to support multiple capabilities per parameter
    * changed `ParamValue::Capability` to `ParamValue::Capacities(Vec<Capability>)` to properly handle RFC 5492 format
    * previously parser only read the first capability in each optional parameter, ignoring subsequent capabilities
    * now correctly parses all capabilities within each optional parameter
    * updated encoding logic to write all capabilities in the vector
* fixed RFC 9072 Extended Optional Parameters Length validation
    * corrected extended parameter format validation (must have non-zero opt_params_len)
    * fixed capability length parsing to always use 1-byte length per RFC 5492, not variable length
    * ensures proper RFC 9072 compliance for extended OPEN message format
* improved RFC 9069 validation for BMP Local RIB peer types
    * fixed multi-protocol capability check to specifically validate MULTIPROTOCOL_EXTENSIONS capability presence
    * previously checked for any capabilities, now correctly validates the required capability type
* added `CorruptedBgpMessage` error type for better BMP parsing error handling
    * provides more specific error information when BGP messages within BMP are corrupted

### Maintenance

* updated dependencies
* updated crate documentation and README
* removed outdated documentation files

## v0.11.1 - 2025-06-06

### Bug fixes

* Fixed an issue where IPv6 NLRI next-hop addresses were not properly passed to `BgpElem` objects.
    * The fix ensures that the `next_hop` value is extracted from either `NEXT_HOP` or `MP_REACHABLE_NLRI` BGP
      attribute, and is correctly set in the `BgpElem` object.
    * Fixes issue [#211](https://github.com/bgpkit/bgpkit-parser/issues/211)
    * Thanks [m-appel](https://github.com/m-appel) for reporting this issue!

### Maintenance

* Apply `cargo clippy` lints to the codebase
* Add more tests to improve code coverage

## v0.11.0 - 2025-02-26

### Breaking changes

* removing string format prefix like `lg:` or `ecv6` for large and extended communities
    * users who work with community value strings will have a unified experience for all community values
    * users can still use SDK to match and check different types of community values

### Highlights

* storing AS path filter regex object for reuse
    * this will improve filter performance
* allow filter messages by community values
    * by converting community values to string and do string comparison
* add `local` flag to allow local-only processing
    * this removes dependencies like `reqwest`
* support converting singleton AsSet to Vec<u32>
    * when calling `to_u32_vec_opt` on AS path object, singleton AsSet will be treated as single ASN

### Bug fixes

* fixed a bug where RIS-live withdrawal messages were not properly parsed

### Documentation

* add new RIS-Live async example

### Maintenance

* update dependencies
* add `.env` to gitignore
* remote unnecessary life-time annotations

## v0.10.11 - 2024-10-27

### Highlights

* Improved RIS Live message types and handling
* clean up dependencies
    * `models` feature is removed, and all dependencies are now required dependencies for the crate
    * `models` module no-longer requires dependencies introduced by parser, like `bytes` for encoding
* decouple `oneio` from `parser` feature
    * `oneio` is no-longer a required dependency for the parser
    * users can now use `parser` feature without `oneio` (with `--no-default-features` specified)
        * to create a new parser, one needs to user `BgpkitParser::from_reader` function instead of `BgpkitParser::new`
    * downstream libraries that only utilize parser code (such as RIS Live parsing) no-longer have to depend on oneio
* improve RouteViews Kafka example by allowing wildcard topic subscription

### Bug fixes

* fixed an issue where when merging `AS_PATH` and `AS4_PATH` segments, the parser incorrectly uses `AS_PATH` segment
  content
    * this issue may manifest as `AS_TRANS` (`AS23456`) appearing in the AS path while the correct 32-bit ASN has been
      sent in `AS4_PATH`

## v0.10.11-beta.1 - 2024-10-16

### Highlights

* Improved RIS Live message types and handling
* clean up dependencies
    * `models` feature is removed, and all dependencies are now required dependencies for the crate
    * `models` module no-longer requires dependencies introduced by parser, like `bytes` for encoding
* decouple `oneio` from `parser` feature
    * `oneio` is no-longer a required dependency for the parser
    * users can now use `parser` feature without `oneio` (with `--no-default-features` specified)
        * to create a new parser, one needs to user `BgpkitParser::from_reader` function instead of `BgpkitParser::new`
    * downstream libraries that only utilize parser code (such as RIS Live parsing) no-longer have to depend on oneio

## v0.10.10 - 2024-08-05

### Highlights

* update `oneio` to v0.17.0
    * now users can set env var `ONEIO_ACCEPT_INVALID_CERTS=true` to disable certificate validation, useful in some
      environment where users do not manage certificates

## v0.10.9 - 2024-04-12

### BMP messages SDK improvements

* expose all pub structs and enums for BMP messages
    * this allows users to access struct definitions and operate on them directly
* added `Copy` to `BmpMsgType`, `BmpPeerType` and `BmpPerPeerHeader`, `PerPeerFlags`, `BmpPeerType`
* implemented `Default`, `PartialEq`, `Eq` and `Hash` for `BmpPerPeerHeader`
    * this allows users and compare and hash `BmpPerPeerHeader` structs
    * also implemented `.strip_timestamp()` to remove the timestamp from the `BmpPerPeerHeader` struct for cases where
      the timestamp is not needed
* rename `MessageBody` to `BmpMessageBody`
* derive `Clone`, `PartialEq` to `BmpMessage` and `MessageBody`
* added serialization/deserialization support for `BmpMessage` and `BmpMessageBody`

## v0.10.8 - 2024-04-05

### Highlights

* improve support for more BMP data types and better error
  handling ([#163](https://github.com/bgpkit/bgpkit-parser/pull/163))
    * added explicit enum `PeerDownReason`, `TerminationReason`, `PeerUpTlvType` instead of saving them as integers
    * added support for AFI-SAFI gauge for `StatisticsReport` message
        * this fixes issue [#162](https://github.com/bgpkit/bgpkit-parser/pull/162)
    * added `UnknownTlvType` and `UnknownTlvValue` errors for parsing BMP TLV records
    * added `Clone` and `PartialEq` derives to most of the BMP message structs

## v0.10.7 - 2024-03-30

### Highlights

* improve end-of-RIB marker detection ([#161](https://github.com/bgpkit/bgpkit-parser/pull/161))

## v0.10.6 - 2024-03-30

### Bug fix

* fixed an code panic issue where malformed RIB dump entry with non-existing peer ID causes a panic
    * also removed a number of unwraps in the code to handle errors more gracefully
    * see issue [#157](https://github.com/bgpkit/bgpkit-parser/issues/158) for details

## v0.10.5 - 2024-03-26

### Highlights

* by default handles only `gzip` and `bzip2` files
    * to support `xz` and `lz` files, use the optional feature `xz` and `lz`

## v0.10.4 - 2024-03-20

### Hot fix

* update `oneio` to `v0.16.4`
    * add `http2` and `charset` feature flag to `reqwest`

## v0.10.3 - 2024-03-20

### Highlights

* fixed an panic issue when sometimes merging AS path segments of 4-byte ASN path and 2-byte ASN path
    * see issue [#156](https://github.com/bgpkit/bgpkit-parser/issues/156) for details
* update `oneio` to `v0.16.3`
    * gzip decompression depends on `flate2`'s `rust-backend` feature instead of `zlib-ng` which requires `cmake` to
      build

## v0.10.2 - 2024-03-06

### Highlights

* added new `ip_version` filter type with values of `ipv4` or `ipv6`
    * library users can use this filter to filter BGP messages by IP version
    * CLI users can specify `-4` or `-6` to filter BGP messages by IP version
* add new dependency security checkups using `cargo audit`
    * all new releases will need to pass `cargo audit` checks before being published
    * weekly `cargo audit` checks added to the CI pipeline

## v0.10.1 - 2024-02-23

### Highlights

* updating `oneio` to `v0.16.2`
    * switching to `flate2` with `zlib-ng` for handling `gzip` files, which is significantly faster than the default
      pure-Rust implementation

## v0.10.0 - 2024-02-12

Version 0.10.0 is a major release with a lot of changes and improvements.

### Highlights

#### MRT Encoding

`bgpkit-parser` now supports encoding MRT messages. The following MRT message types are supported:

- TableDumpV1
- TableDumpV2
- BGP4MP
  It also supports encoding BMP messages into MRT files.

Example of writing BgpElems into a file RIB dump file:

```rust
let mut encoder = bgpkit_parser::encoder::MrtRibEncoder::new();
for elem in parser {
encoder.process_elem( & elem);
}
let mut writer = oneio::get_writer("filtered.rib.gz").unwrap();
writer.write_all(encoder.export_bytes().as_ref()).unwrap();
drop(writer);
```

Another example of writing `BgpElem` to BGP updates bytes:

```rust
let mut encoder = bgpkit_parser::encoder::MrtUpdatesEncoder::new();
let mut elem = BgpElem::default ();
elem.peer_ip = IpAddr::V4("10.0.0.1".parse().unwrap());
elem.peer_asn = Asn::from(65000);
elem.prefix.prefix = "10.250.0.0/24".parse().unwrap();
encoder.process_elem( & elem);
elem.prefix.prefix = "10.251.0.0/24".parse().unwrap();
encoder.process_elem( & elem);
let bytes = encoder.export_bytes();

let mut cursor = Cursor::new(bytes.clone());
while cursor.has_remaining() {
let parsed = parse_mrt_record( & mut cursor).unwrap();
dbg ! ( & parsed);
}
```

See `encoder` module for more details.

#### Better developer experiences

- added several utility functions to `BgpElem`
    - `.is_announcement()`: check if the BGP element is an announcement
    - `.get_as_path_opt()`: get the AS path if it exists and no AS set or confederated segments
    - `.get_origin_asn_opt()`: get the origin ASN if it exists
- full `serde` serialization support
- add `BgpElem` to PSV (pipe-separated values) conversion
- improved time-related filters parsing
    - `ts_start` `start_ts` `ts_end` `end_ts` are all supported
- many quality of life improvements by [@jmeggitt](https://github.com/jmeggitt)
    - https://github.com/bgpkit/bgpkit-parser/pull/122
    - https://github.com/bgpkit/bgpkit-parser/pull/123

#### Improved testing coverage

- `bgpkit-parser` code test coverage is now at 92%.
    - codecov.io coverage report is available at https://app.codecov.io/gh/bgpkit/bgpkit-parser

#### TLS backend choice

- by default, `bgpkit-parser` now uses `rustls` as the default TLS backend
    - `openssl` is still supported, but it is no longer the default
    - `openssl` support can be enabled by using the `native-tls` feature flag and set default features to `false`

### Added RFCs support

- [`RFC 4724: Graceful Restart Mechanism for BGP`][rfc4724]
- [`RFC 8671 Support for Adj-RIB-Out in the BGP Monitoring Protocol (BMP)`][rfc8671]
- [`RFC 9069: Support for Local RIB in the BGP Monitoring Protocol (BMP)`][rfc9069]
- the supported RFCs list is documented at https://github.com/bgpkit/bgpkit-parser?tab=readme-ov-file#rfcs-support

[rfc4724]: https://www.rfc-editor.org/rfc/rfc4724

[rfc8671]: https://www.rfc-editor.org/rfc/rfc8671

[rfc9069]: https://www.rfc-editor.org/rfc/rfc9069

### Fixes

- fixed a bug where when multiple `AsSequences` are present, only the first one is parsed
    - issue: https://github.com/bgpkit/bgpkit-parser/issues/140
- fixed a bug where the parser panics when messages are truncated
    - https://github.com/bgpkit/bgpkit-parser/issues/149

### Other changes

- Move pybgpkit to its own repository at https://github.com/bgpkit/pybgpkit
- CLI build feature changed from `build-binary` to `cli`
- add more ways to install compiled `bgpkit-parser` CLI
    - homebrew on macOS: `brew install bgpkit/tap/bgpkit-parser`
    - other platforms: `cargo binstall bgpkit-parser`

## v0.10.0-beta.3 - 2024-02-08

### Highlights

`Bytes::split_to` will panic if not enough bytes available.
We added multiple safety checks to make sure enough bytes are available before calling `.split_to()` function.
If not enough bytes available, it will send out a `TruncatedMsg` error.
The current iterator will catch the error and skip the remainder of the message.

### Breaking changes

- remove `IoNotEnoughBytes`, and use `TruncatedMsg` when not enough bytes available to read

### Other changes

- bump `bytes` crate version to `1.5.0`

## v0.10.0-beta.2 - 2024-01-29

### Highlights

- switch to `rustls` as default TLS backend and remove unnecessary build dependencies and feature flags
    - updated `oneio` to v0.16.0
    - remove `openssl` and `vendored-openssl` dependency and feature flag for building CLI binary
    - remove `ureq` dev-dependency

### Release process changes

- added `cargo binstall` support
- added SHA256 checksum to corresponding release binary files

## v0.10.0-beta.1 - 2024-01-03

* add TableDumpV2 support: https://github.com/bgpkit/bgpkit-parser/pull/146
* increase code test coverage to 92%: https://github.com/bgpkit/bgpkit-parser/pull/147
