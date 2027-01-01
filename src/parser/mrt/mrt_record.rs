use super::mrt_header::HeaderBuf;
use crate::bmp::messages::{BmpMessage, BmpMessageBody};
use crate::error::{check_max, EncodingError, ParserError};
use crate::models::*;
use crate::parser::{
    parse_bgp4mp, parse_legacy_bgp, parse_table_dump_messages, parse_table_dump_v2_message,
    ParserErrorWithBytes,
};
use crate::utils::convert_timestamp;
use bytes::{BufMut, Bytes, BytesMut};
use log::warn;
use std::convert::TryFrom;
use std::fs::File;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// Raw MRT record containing the common header and unparsed message bytes.
/// This allows for lazy parsing of the MRT message body, and provides
/// utilities for debugging and exporting problematic records.
#[derive(Debug, Clone)]
pub struct RawMrtRecord {
    pub common_header: CommonHeader,
    /// The raw bytes of the MRT common header (as read from the wire).
    pub header_bytes: Bytes,
    /// The raw bytes of the MRT message body (excluding the common header).
    pub message_bytes: Bytes,
}

/// Internal framing error that retains MRT header context when it was parsed.
pub(crate) struct RawMrtRecordError {
    pub(crate) error: ParserError,
    pub(crate) common_header: Option<CommonHeader>,
    pub(crate) bytes: Option<Vec<u8>>,
    /// A rejected header's declared body was read in full, so the next read starts
    /// after this record, though not necessarily on a true boundary.
    pub(crate) record_consumed: bool,
}

impl RawMrtRecord {
    /// Parse the raw MRT record into a fully parsed MrtRecord.
    /// This consumes the RawMrtRecord and returns a MrtRecord.
    pub fn parse(self) -> Result<MrtRecord, ParserError> {
        let message = parse_mrt_body(
            self.common_header.entry_type as u16,
            self.common_header.entry_subtype,
            self.message_bytes,
        )?;

        Ok(MrtRecord {
            common_header: self.common_header,
            message,
        })
    }

    /// Returns the complete MRT record as raw bytes (header + message body).
    ///
    /// This returns the exact bytes as they were read from the wire,
    /// without any re-encoding. This is useful for debugging problematic
    /// MRT records by exporting them as-is to a file for further analysis.
    ///
    /// # Example
    /// ```ignore
    /// let raw_record = parser.into_raw_record_iter().next().unwrap();
    /// let bytes = raw_record.raw_bytes();
    /// std::fs::write("record.mrt", &bytes).unwrap();
    /// ```
    pub fn raw_bytes(&self) -> Bytes {
        let mut bytes = BytesMut::with_capacity(self.header_bytes.len() + self.message_bytes.len());
        bytes.put_slice(&self.header_bytes);
        bytes.put_slice(&self.message_bytes);
        bytes.freeze()
    }

    /// Writes the raw MRT record (header + message body) to a file.
    ///
    /// This is useful for extracting problematic MRT records for debugging
    /// or further analysis with other tools.
    ///
    /// # Arguments
    /// * `path` - The path to write the raw bytes to.
    ///
    /// # Example
    /// ```ignore
    /// let raw_record = parser.into_raw_record_iter().next().unwrap();
    /// raw_record.write_raw_bytes("problematic_record.mrt").unwrap();
    /// ```
    pub fn write_raw_bytes<P: AsRef<Path>>(&self, path: P) -> std::io::Result<()> {
        let mut file = File::create(path)?;
        file.write_all(&self.header_bytes)?;
        file.write_all(&self.message_bytes)?;
        Ok(())
    }

    /// Appends the raw MRT record (header + message body) to a file.
    ///
    /// This is useful for collecting multiple problematic records into a single file.
    ///
    /// # Arguments
    /// * `path` - The path to append the raw bytes to.
    ///
    /// # Example
    /// ```ignore
    /// for raw_record in parser.into_raw_record_iter() {
    ///     if is_problematic(&raw_record) {
    ///         raw_record.append_raw_bytes("problematic_records.mrt").unwrap();
    ///     }
    /// }
    /// ```
    pub fn append_raw_bytes<P: AsRef<Path>>(&self, path: P) -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        file.write_all(&self.header_bytes)?;
        file.write_all(&self.message_bytes)?;
        Ok(())
    }

    /// Returns the total length of the complete MRT record in bytes (header + body).
    pub fn total_bytes_len(&self) -> usize {
        self.header_bytes.len() + self.message_bytes.len()
    }
}

pub fn chunk_mrt_record(input: &mut impl Read) -> Result<RawMrtRecord, ParserErrorWithBytes> {
    chunk_mrt_record_with_context(input).map_err(|error| ParserErrorWithBytes {
        error: error.error,
        bytes: error.bytes,
    })
}

/// One framed record whose header bytes stay in a fixed buffer.
///
/// The raw-record API hands back the header as `Bytes`; the default parse path only needs those
/// bytes to report an error, so it keeps them here instead of allocating per record.
pub(crate) struct ChunkedRecord {
    pub(crate) common_header: CommonHeader,
    header: HeaderBuf,
    pub(crate) body: Vec<u8>,
}

impl ChunkedRecord {
    fn header_bytes(&self) -> &[u8] {
        self.header.as_slice()
    }
}

/// Read one raw MRT record while retaining parsed header context on framing errors.
pub(crate) fn chunk_mrt_record_with_context(
    input: &mut impl Read,
) -> Result<RawMrtRecord, RawMrtRecordError> {
    let chunk = read_chunk(input)?;
    Ok(RawMrtRecord {
        common_header: chunk.common_header,
        header_bytes: Bytes::copy_from_slice(chunk.header_bytes()),
        message_bytes: Bytes::from(chunk.body),
    })
}

/// Read one MRT record, keeping the header bytes in a stack buffer and the body in an owned `Vec`.
fn read_chunk(input: &mut impl Read) -> Result<ChunkedRecord, RawMrtRecordError> {
    let mut framer = crate::parser::mrt::frame::Framer::default();
    let mut body = Vec::new();
    let (common_header, header, body_len) = {
        let frame = framer
            .next(input, &mut body)
            .map_err(|error| RawMrtRecordError {
                error: error.error,
                common_header: error.header,
                bytes: error.bytes,
                record_consumed: error.consumed,
            })?;
        (frame.header, frame.raw_header, frame.body.len())
    };
    let mut owned = std::mem::take(&mut body);
    owned.truncate(body_len);
    Ok(ChunkedRecord {
        common_header,
        header,
        body: owned,
    })
}

pub fn parse_mrt_record(input: &mut impl Read) -> Result<MrtRecord, ParserErrorWithBytes> {
    parse_mrt_record_with_zebra_compat(input).map(|(record, _)| record)
}

pub(crate) fn raw_record_uses_zebra_compat(raw_record: &RawMrtRecord) -> bool {
    matches!(
        raw_record.common_header.entry_type,
        EntryType::BGP4MP | EntryType::BGP4MP_ET
    ) && crate::parser::mrt::messages::bgp4mp::uses_zebra_compat(
        raw_record.common_header.entry_subtype,
        &raw_record.message_bytes,
    )
}

pub(crate) fn parse_mrt_record_with_zebra_compat(
    input: &mut impl Read,
) -> Result<(MrtRecord, bool), ParserErrorWithBytes> {
    parse_mrt_record_with_zebra_compat_consumed(input).map(|(record, used, _)| (record, used))
}

/// Like `parse_mrt_record_with_zebra_compat`, also returning the number of
/// decompressed stream bytes consumed by the record attempt.
pub(crate) fn parse_mrt_record_with_zebra_compat_consumed(
    input: &mut impl Read,
) -> Result<(MrtRecord, bool, usize), ParserErrorWithBytes> {
    let chunk = read_chunk(input).map_err(|error| ParserErrorWithBytes {
        error: error.error,
        bytes: error.bytes,
    })?;
    let consumed = chunk.header_bytes().len() + chunk.body.len();

    let common_header = chunk.common_header;
    // Only the error path needs the wire bytes; cloning the `Bytes` handle below is a refcount
    // bump, while keeping the header on the stack avoids a per-record allocation on success.
    let mut header = [0u8; 16];
    let header_bytes = chunk.header_bytes();
    let header_len = header_bytes.len();
    header[..header_len].copy_from_slice(header_bytes);
    let body = Bytes::from(chunk.body);
    let wire_bytes = body.clone();

    let used_zebra_compat = matches!(
        common_header.entry_type,
        EntryType::BGP4MP | EntryType::BGP4MP_ET
    ) && crate::parser::mrt::messages::bgp4mp::uses_zebra_compat(
        common_header.entry_subtype,
        &body,
    );

    match parse_mrt_body(
        common_header.entry_type as u16,
        common_header.entry_subtype,
        body,
    ) {
        Ok(message) => Ok((
            MrtRecord {
                common_header,
                message,
            },
            used_zebra_compat,
            consumed,
        )),
        Err(error) => {
            let mut bytes = Vec::with_capacity(header_len + wire_bytes.len());
            bytes.extend_from_slice(&header[..header_len]);
            bytes.extend_from_slice(&wire_bytes);
            Err(ParserErrorWithBytes {
                error,
                bytes: Some(bytes),
            })
        }
    }
}

/// Parse an already-chunked raw record instead of reading the next one.
pub(crate) fn parse_chunked_record_with_zebra_compat(
    raw_record: RawMrtRecord,
) -> Result<(MrtRecord, bool), ParserErrorWithBytes> {
    let used_zebra_compat = raw_record_uses_zebra_compat(&raw_record);
    // Parse from a clone so the original is available for raw_bytes() on error,
    // avoiding manual reassembly that could diverge from RawMrtRecord::raw_bytes().
    match raw_record.clone().parse() {
        Ok(record) => Ok((record, used_zebra_compat)),
        Err(e) => Err(ParserErrorWithBytes {
            error: e,
            bytes: Some(raw_record.raw_bytes().to_vec()),
        }),
    }
}

/// Parse MRT message body with given entry type and subtype.
///
/// The entry type and subtype are parsed from the common header. The message body is parsed
/// according to the entry type and subtype. The message body is the remaining bytes after the
/// common header. The length of the message body is also parsed from the common header.
pub fn parse_mrt_body(
    entry_type: u16,
    entry_subtype: u16,
    data: Bytes,
) -> Result<MrtMessage, ParserError> {
    let etype = EntryType::try_from(entry_type)?;

    let message: MrtMessage = match &etype {
        EntryType::TABLE_DUMP => {
            let mut messages = parse_table_dump_messages(entry_subtype, data)?;
            if messages.len() == 1 {
                MrtMessage::TableDumpMessage(messages.remove(0))
            } else {
                MrtMessage::TableDumpMessageBatch(messages)
            }
        }
        EntryType::TABLE_DUMP_V2 => {
            let msg = parse_table_dump_v2_message(entry_subtype, data);
            match msg {
                Ok(msg) => MrtMessage::TableDumpV2Message(msg),
                Err(e) => {
                    return Err(e);
                }
            }
        }
        EntryType::BGP4MP | EntryType::BGP4MP_ET => {
            let msg = parse_bgp4mp(entry_subtype, data);
            match msg {
                Ok(msg) => MrtMessage::Bgp4Mp(msg),
                Err(e) => {
                    return Err(e);
                }
            }
        }
        EntryType::BGP => MrtMessage::LegacyBgp(parse_legacy_bgp(entry_subtype, data)?),
        v => {
            // deprecated
            return Err(ParserError::Unsupported(format!(
                "unsupported MRT type: {v:?}"
            )));
        }
    };
    Ok(message)
}

impl MrtRecord {
    pub fn encode(&self) -> Result<Bytes, EncodingError> {
        let message_bytes = self.message.encode(self.common_header.entry_subtype)?;
        let mut new_header = self.common_header;
        if message_bytes.len() != new_header.length as usize {
            warn!(
                "message length {} does not match the length in the header {} (encoding MRT record)",
                message_bytes.len(),
                new_header.length
            );
        }
        check_max(
            "MRT record message length",
            message_bytes.len(),
            u32::MAX as usize,
        )?;
        new_header.length = message_bytes.len() as u32;
        let header_bytes = new_header.encode();

        // // debug begins
        // let parsed_body = parse_mrt_body(
        //     self.common_header.entry_type as u16,
        //     self.common_header.entry_subtype,
        //     message_bytes.clone(),
        // )
        // .unwrap();
        // assert!(self.message == parsed_body);
        // // debug ends

        let mut bytes = BytesMut::with_capacity(header_bytes.len() + message_bytes.len());
        bytes.put_slice(&header_bytes);
        bytes.put_slice(&message_bytes);
        Ok(bytes.freeze())
    }
}

impl TryFrom<&BmpMessage> for MrtRecord {
    type Error = String;

    fn try_from(bmp_message: &BmpMessage) -> Result<Self, Self::Error> {
        let mut bgp_message = match &bmp_message.message_body {
            BmpMessageBody::RouteMonitoring(m) => m.bgp_message.clone(),
            _ => return Err("unsupported bmp message type".to_string()),
        };
        // The MRT output uses 4-octet ASNs. An attribute that fit one length octet at the BMP
        // session's 2-octet width can grow past 255 octets here; move the flag with the body.
        if let BgpMessage::Update(update) = &mut bgp_message {
            update.attributes.promote_extended_flags(AsnLength::Bits32);
        }
        let bmp_header = match &bmp_message.per_peer_header {
            Some(h) => h,
            None => return Err("missing per peer header".to_string()),
        };

        let local_ip = match bmp_header.peer_ip {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        let local_asn = match bmp_header.peer_asn.is_four_byte() {
            true => Asn::new_32bit(0),
            false => Asn::new_16bit(0),
        };

        // A BMP feed cannot say whether the session negotiated ADD-PATH, but the
        // parsed update can: pick the subtype that matches its identifiers.
        let msg_type = if crate::parser::mrt::messages::bgp4mp::carries_path_ids(&bgp_message) {
            Bgp4MpType::MessageAs4Addpath
        } else {
            Bgp4MpType::MessageAs4
        };

        let bgp4mp_message = Bgp4MpMessage {
            msg_type,
            peer_asn: bmp_header.peer_asn,
            local_asn,
            interface_index: 0,
            peer_ip: bmp_header.peer_ip,
            local_ip,
            bgp_message,
        };

        let mrt_message = MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(bgp4mp_message));

        let (seconds, microseconds) = convert_timestamp(bmp_header.timestamp);

        let subtype = msg_type as u16;
        let encoded_message = mrt_message
            .encode(subtype)
            .map_err(|e| format!("cannot encode MRT message: {e}"))?;
        let mrt_header = CommonHeader {
            timestamp: seconds,
            microsecond_timestamp: Some(microseconds),
            entry_type: EntryType::BGP4MP_ET,
            entry_subtype: msg_type as u16,
            length: encoded_message.len() as u32,
        };

        Ok(MrtRecord {
            common_header: mrt_header,
            message: mrt_message,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bmp::messages::headers::{BmpPeerType, PeerFlags, PerPeerFlags};
    use crate::bmp::messages::{BmpCommonHeader, BmpMsgType, BmpPerPeerHeader, RouteMonitoring};
    use crate::models::{AttributeValue, Origin};
    use crate::parser::mrt::frame::MAX_MRT_MESSAGE_LEN;
    use crate::parser::mrt::messages::table_dump::encode_table_dump_batch;
    use std::io::Cursor;
    use std::net::Ipv4Addr;
    use std::str::FromStr;
    use tempfile::tempdir;

    fn table_dump_message(prefix: &str) -> TableDumpMessage {
        let mut attributes = Attributes::default();
        attributes.add_attr(AttributeValue::Origin(Origin::IGP).into());
        TableDumpMessage {
            view_number: 0,
            sequence_number: 1,
            prefix: prefix.parse().unwrap(),
            status: 1,
            originated_time: 946_684_800,
            peer_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            peer_asn: Asn::new_16bit(64512),
            attributes,
        }
    }

    #[test]
    fn test_raw_mrt_record_raw_bytes() {
        let header = CommonHeader {
            timestamp: 1609459200,
            microsecond_timestamp: None,
            entry_type: EntryType::BGP4MP,
            entry_subtype: 4,
            length: 10,
        };
        let header_bytes = Bytes::from_static(&[
            0x5f, 0xee, 0x6a, 0x80, // timestamp
            0x00, 0x10, // entry type
            0x00, 0x04, // entry subtype
            0x00, 0x00, 0x00, 0x0a, // length
        ]);
        let message_bytes = Bytes::from_static(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);

        let raw_record = RawMrtRecord {
            common_header: header,
            header_bytes,
            message_bytes,
        };

        let mrt_bytes = raw_record.raw_bytes();
        // Header is 12 bytes + 10 bytes body = 22 bytes total
        assert_eq!(mrt_bytes.len(), 22);
        assert_eq!(raw_record.total_bytes_len(), 22);
    }

    #[test]
    fn test_raw_mrt_record_raw_bytes_with_et() {
        let header = CommonHeader {
            timestamp: 1609459200,
            microsecond_timestamp: Some(500000),
            entry_type: EntryType::BGP4MP_ET,
            entry_subtype: 4,
            length: 10,
        };
        let header_bytes = Bytes::from_static(&[
            0x5f, 0xee, 0x6a, 0x80, // timestamp
            0x00, 0x11, // entry type (BGP4MP_ET = 17)
            0x00, 0x04, // entry subtype
            0x00, 0x00, 0x00, 0x0e, // length (10 + 4 for microseconds)
            0x00, 0x07, 0xa1, 0x20, // microsecond timestamp (500000)
        ]);
        let message_bytes = Bytes::from_static(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);

        let raw_record = RawMrtRecord {
            common_header: header,
            header_bytes,
            message_bytes,
        };

        let mrt_bytes = raw_record.raw_bytes();
        // ET Header is 16 bytes + 10 bytes body = 26 bytes total
        assert_eq!(mrt_bytes.len(), 26);
        assert_eq!(raw_record.total_bytes_len(), 26);
    }

    #[test]
    fn test_raw_mrt_record_write_to_file() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("test_record.mrt");

        let header = CommonHeader {
            timestamp: 1609459200,
            microsecond_timestamp: None,
            entry_type: EntryType::BGP4MP,
            entry_subtype: 4,
            length: 5,
        };
        let header_bytes = Bytes::from_static(&[
            0x5f, 0xee, 0x6a, 0x80, // timestamp
            0x00, 0x10, // entry type
            0x00, 0x04, // entry subtype
            0x00, 0x00, 0x00, 0x05, // length
        ]);
        let message_bytes = Bytes::from_static(&[1, 2, 3, 4, 5]);

        let raw_record = RawMrtRecord {
            common_header: header,
            header_bytes,
            message_bytes,
        };

        raw_record.write_raw_bytes(&file_path).unwrap();

        let written_bytes = std::fs::read(&file_path).unwrap();
        assert_eq!(written_bytes.len(), 17); // 12 header + 5 body
    }

    #[test]
    fn test_raw_mrt_record_append_to_file() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("test_records.mrt");

        let header = CommonHeader {
            timestamp: 1609459200,
            microsecond_timestamp: None,
            entry_type: EntryType::BGP4MP,
            entry_subtype: 4,
            length: 3,
        };
        let header_bytes = Bytes::from_static(&[
            0x5f, 0xee, 0x6a, 0x80, // timestamp
            0x00, 0x10, // entry type
            0x00, 0x04, // entry subtype
            0x00, 0x00, 0x00, 0x03, // length
        ]);
        let message_bytes = Bytes::from_static(&[1, 2, 3]);

        let raw_record = RawMrtRecord {
            common_header: header,
            header_bytes,
            message_bytes,
        };

        raw_record.append_raw_bytes(&file_path).unwrap();
        raw_record.append_raw_bytes(&file_path).unwrap();

        let written_bytes = std::fs::read(&file_path).unwrap();
        assert_eq!(written_bytes.len(), 30); // (12 header + 3 body) * 2
    }

    #[test]
    fn test_try_from_bmp_message() {
        let bmp_message = BmpMessage {
            common_header: BmpCommonHeader {
                version: 0,
                msg_len: 0,
                msg_type: BmpMsgType::RouteMonitoring,
            },
            per_peer_header: Some(BmpPerPeerHeader {
                peer_asn: Asn::new_32bit(0),
                peer_ip: IpAddr::from_str("10.0.0.1").unwrap(),
                peer_bgp_id: Ipv4Addr::from_str("10.0.0.2").unwrap(),
                timestamp: 0.0,
                peer_type: BmpPeerType::Global,
                peer_flags: PerPeerFlags::PeerFlags(PeerFlags::empty()),
                peer_distinguisher: 0,
            }),
            message_body: BmpMessageBody::RouteMonitoring(RouteMonitoring {
                bgp_message: BgpMessage::KeepAlive,
                tlvs: Vec::new(),
            }),
        };

        let mrt_record = MrtRecord::try_from(&bmp_message).unwrap();
        assert_eq!(mrt_record.common_header.entry_type, EntryType::BGP4MP_ET);
    }

    #[test]
    fn test_try_from_bmp_message_selects_the_add_path_subtype() {
        // A BMP session cannot say whether ADD-PATH was negotiated, but the
        // parsed update can: the conversion has to pick the subtype that
        // matches its route identifiers or the record decodes into garbage.
        let route = EvpnNlri {
            path_id: Some(7),
            route_type: EvpnRouteType::MacIpAdvertisement,
            route_distinguisher: RouteDistinguisher([0, 1, 10, 10, 0, 11, 0, 2]),
            payload: EvpnRoutePayload::MacIpAdvertisement(MacIpAdvertisement {
                esi: [0; 10],
                ethernet_tag_id: 0,
                mac: [0xaa, 0xc1, 0xab, 0x73, 0x01, 0x4d],
                ip: None,
                raw_label: 100,
                raw_label2: None,
            }),
        };
        let update = BgpUpdateMessage {
            withdrawn_prefixes: vec![],
            attributes: Attributes::from_iter(vec![AttributeValue::MpReachNlri(
                Nlri::new_evpn_reachable(
                    Some(IpAddr::from_str("10.10.0.11").unwrap()),
                    vec![route],
                ),
            )]),
            announced_prefixes: vec![],
        };
        let bmp_message = BmpMessage {
            common_header: BmpCommonHeader {
                version: 3,
                msg_len: 0,
                msg_type: BmpMsgType::RouteMonitoring,
            },
            per_peer_header: Some(BmpPerPeerHeader {
                peer_asn: Asn::new_32bit(65000),
                peer_ip: IpAddr::from_str("10.10.0.11").unwrap(),
                peer_bgp_id: Ipv4Addr::from_str("10.10.0.11").unwrap(),
                timestamp: 0.0,
                peer_type: BmpPeerType::Global,
                peer_flags: PerPeerFlags::PeerFlags(PeerFlags::empty()),
                peer_distinguisher: 0,
            }),
            message_body: BmpMessageBody::RouteMonitoring(RouteMonitoring {
                bgp_message: BgpMessage::Update(update),
                tlvs: Vec::new(),
            }),
        };

        let record = MrtRecord::try_from(&bmp_message).unwrap();
        assert_eq!(
            record.common_header.entry_subtype,
            Bgp4MpType::MessageAs4Addpath as u16
        );
        // And the result survives a round trip through its own encoding.
        let encoded = record.encode().expect("the converted record encodes");
        let mut cursor = std::io::Cursor::new(encoded);
        let reparsed = crate::parse_mrt_record(&mut cursor).expect("the record parses back");
        assert_eq!(
            reparsed.common_header.entry_subtype,
            Bgp4MpType::MessageAs4Addpath as u16
        );
    }

    #[test]
    fn test_try_from_bmp_message_rejects_mixed_path_ids() {
        let update = BgpUpdateMessage {
            withdrawn_prefixes: vec![],
            attributes: Attributes::default(),
            announced_prefixes: vec![
                NetworkPrefix::new("203.0.113.0/24".parse().unwrap(), Some(7)),
                NetworkPrefix::new("198.51.100.0/24".parse().unwrap(), None),
            ],
        };
        let bmp_message = BmpMessage {
            common_header: BmpCommonHeader {
                version: 3,
                msg_len: 0,
                msg_type: BmpMsgType::RouteMonitoring,
            },
            per_peer_header: Some(BmpPerPeerHeader {
                peer_asn: Asn::new_32bit(65000),
                peer_ip: IpAddr::from_str("10.10.0.11").unwrap(),
                peer_bgp_id: Ipv4Addr::from_str("10.10.0.11").unwrap(),
                timestamp: 0.0,
                peer_type: BmpPeerType::Global,
                peer_flags: PerPeerFlags::PeerFlags(PeerFlags::empty()),
                peer_distinguisher: 0,
            }),
            message_body: BmpMessageBody::RouteMonitoring(RouteMonitoring {
                bgp_message: BgpMessage::Update(update),
                tlvs: Vec::new(),
            }),
        };

        let err = MrtRecord::try_from(&bmp_message)
            .expect_err("a mixed ADD-PATH update cannot be converted to one subtype");
        assert!(err.contains("mixing"), "{err}");
    }

    #[test]
    fn test_try_from_bmp_message_widens_a_long_as_path() {
        // A BMP session that uses 2-octet ASNs can carry an AS_PATH that fits one length octet.
        // The MRT output uses 4-octet ASNs, so the same path can cross 255 octets. The conversion
        // must carry the EXTENDED length flag with the widened body.
        for asn_count in [63usize, 64] {
            let update = BgpUpdateMessage {
                withdrawn_prefixes: vec![],
                attributes: Attributes::from_iter(vec![
                    AttributeValue::Origin(Origin::IGP),
                    AttributeValue::AsPath(AsPath::from_sequence(vec![64496u32; asn_count])),
                    AttributeValue::NextHop(IpAddr::from_str("192.0.2.1").unwrap()),
                ]),
                announced_prefixes: vec!["203.0.113.0/24".parse().unwrap()],
            };
            let bmp_message = BmpMessage {
                common_header: BmpCommonHeader {
                    version: 3,
                    msg_len: 0,
                    msg_type: BmpMsgType::RouteMonitoring,
                },
                per_peer_header: Some(BmpPerPeerHeader {
                    peer_asn: Asn::new_16bit(65000),
                    peer_ip: IpAddr::from_str("192.0.2.2").unwrap(),
                    peer_bgp_id: Ipv4Addr::from_str("192.0.2.2").unwrap(),
                    timestamp: 0.0,
                    peer_type: BmpPeerType::Global,
                    peer_flags: PerPeerFlags::PeerFlags(PeerFlags::empty()),
                    peer_distinguisher: 0,
                }),
                message_body: BmpMessageBody::RouteMonitoring(RouteMonitoring {
                    bgp_message: BgpMessage::Update(update),
                    tlvs: Vec::new(),
                }),
            };

            let record = MrtRecord::try_from(&bmp_message)
                .unwrap_or_else(|error| panic!("{asn_count} ASNs: {error}"));
            let encoded = record
                .encode()
                .unwrap_or_else(|error| panic!("{asn_count} ASNs: {error}"));
            let mut cursor = Cursor::new(encoded);
            crate::parse_mrt_record(&mut cursor)
                .unwrap_or_else(|error| panic!("{asn_count} ASNs: {error}"));
        }
    }

    #[test]
    fn test_parse_mrt_body() {
        let mut data = BytesMut::new();
        data.put_u16(0);
        data.put_u16(0);
        data.put_u32(0);
        data.put_u16(0);

        let result = parse_mrt_body(0, 0, data.freeze());
        assert!(result.is_err());
    }

    #[test]
    fn test_mrt_record_encode_updates_header_length() {
        let record = MrtRecord {
            common_header: CommonHeader {
                timestamp: 1609459200,
                microsecond_timestamp: None,
                entry_type: EntryType::BGP4MP,
                entry_subtype: Bgp4MpType::MessageAs4 as u16,
                length: 0,
            },
            message: MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(Bgp4MpMessage {
                msg_type: Bgp4MpType::MessageAs4,
                peer_asn: Asn::new_32bit(65000),
                local_asn: Asn::new_32bit(65001),
                interface_index: 1,
                peer_ip: IpAddr::from_str("10.0.0.1").unwrap(),
                local_ip: IpAddr::from_str("10.0.0.2").unwrap(),
                bgp_message: BgpMessage::KeepAlive,
            })),
        };

        let encoded = record.encode().unwrap();
        let mut cursor = Cursor::new(encoded);
        let parsed = parse_mrt_record(&mut cursor).unwrap();
        let expected_len = parsed
            .message
            .encode(parsed.common_header.entry_subtype)
            .unwrap()
            .len() as u32;

        assert_eq!(parsed.common_header.length, expected_len);
    }

    #[test]
    fn chunk_recovers_four_byte_short_table_dump_and_preserves_alignment() {
        let body = encode_table_dump_batch(
            &[
                table_dump_message("192.0.2.0/24"),
                table_dump_message("198.51.100.0/24"),
            ],
            1,
        )
        .unwrap();
        let header = CommonHeader {
            timestamp: 946_684_800,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP,
            entry_subtype: 1,
            length: (body.len() - 4) as u32,
        };
        let next_body = Bytes::from_static(&[0, 1, 192, 0, 2, 1, 0, 2, 192, 0, 2, 2]);
        let next_header = CommonHeader {
            timestamp: 946_684_801,
            microsecond_timestamp: None,
            entry_type: EntryType::BGP,
            entry_subtype: 7,
            length: next_body.len() as u32,
        };

        let mut wire = BytesMut::new();
        wire.put_slice(&header.encode());
        wire.put_slice(&body);
        wire.put_slice(&next_header.encode());
        wire.put_slice(&next_body);
        let mut cursor = Cursor::new(wire.freeze());

        let first = chunk_mrt_record(&mut cursor).unwrap();
        assert_eq!(first.message_bytes, body);
        assert!(matches!(
            first.parse().unwrap().message,
            MrtMessage::TableDumpMessageBatch(messages) if messages.len() == 2
        ));
        let second = chunk_mrt_record(&mut cursor).unwrap();
        assert_eq!(second.common_header, next_header);
        assert!(matches!(
            second.parse().unwrap().message,
            MrtMessage::LegacyBgp(LegacyBgp::Message(LegacyBgpMessage {
                bgp_message: BgpMessage::KeepAlive,
                ..
            }))
        ));
    }

    #[test]
    fn chunk_does_not_overread_near_match_table_dump() {
        let body = encode_table_dump_batch(&[table_dump_message("192.0.2.0/24")], 1).unwrap();
        let declared_length = body.len() - 3;
        let header = CommonHeader {
            timestamp: 946_684_800,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP,
            entry_subtype: 1,
            length: declared_length as u32,
        };
        let mut wire = BytesMut::new();
        wire.put_slice(&header.encode());
        wire.put_slice(&body);
        wire.put_slice(&[0xaa; 12]);
        let mut cursor = Cursor::new(wire.freeze());

        let raw = chunk_mrt_record(&mut cursor).unwrap();
        assert_eq!(raw.message_bytes.len(), declared_length);
        assert_eq!(cursor.position(), (12 + declared_length) as u64);
        let error = raw.parse().unwrap_err();
        assert!(matches!(error, ParserError::TruncatedMsg(_)));
    }

    /// A reader that returns `data` up to `fail_after` bytes and then raises an I/O error.
    struct FailingReader {
        data: Vec<u8>,
        pos: usize,
        fail_after: usize,
    }

    impl Read for FailingReader {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if self.pos >= self.fail_after {
                return Err(std::io::Error::other("reader exploded"));
            }
            let n = (self.fail_after - self.pos)
                .min(out.len())
                .min(self.data.len() - self.pos);
            out[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    /// Bytes read before a mid-header I/O error must stay in the reported error bytes, including
    /// the microseconds of an ET header.
    #[test]
    fn chunk_errors_keep_partial_extended_timestamp_on_io_error() {
        let mut wire = BytesMut::new();
        wire.put_u32(1); // timestamp
        wire.put_u16(EntryType::BGP4MP_ET as u16);
        wire.put_u16(4); // subtype
        wire.put_u32(9); // length, including the 4-byte microsecond field
        wire.put_u32(230_000); // microseconds
        let wire = wire.freeze();

        for consumed in [13usize, 14, 15] {
            let mut reader = FailingReader {
                data: wire.to_vec(),
                pos: 0,
                fail_after: consumed,
            };
            let error = chunk_mrt_record(&mut reader).unwrap_err();
            assert_eq!(
                error.bytes.as_deref(),
                Some(&wire[..consumed]),
                "an I/O error after {consumed} header bytes must report those bytes"
            );
        }
    }

    /// A reader that yields `data` and then reports a clean end of stream.
    struct ShortReader {
        data: Vec<u8>,
        pos: usize,
    }

    impl Read for ShortReader {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            let n = out.len().min(self.data.len() - self.pos);
            out[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    /// The same partial-header accounting applies when the stream simply ends.
    #[test]
    fn chunk_errors_keep_partial_extended_timestamp_on_clean_eof() {
        let mut wire = BytesMut::new();
        wire.put_u32(1);
        wire.put_u16(EntryType::BGP4MP_ET as u16);
        wire.put_u16(4);
        wire.put_u32(9);
        wire.put_u32(230_000);
        let wire = wire.freeze();

        for consumed in [13usize, 14, 15] {
            let mut reader = ShortReader {
                data: wire[..consumed].to_vec(),
                pos: 0,
            };
            let error = chunk_mrt_record(&mut reader).unwrap_err();
            assert_eq!(
                error.bytes.as_deref(),
                Some(&wire[..consumed]),
                "an end of stream after {consumed} header bytes must report those bytes"
            );
        }
    }

    #[test]
    fn chunk_errors_include_invalid_header_and_partial_body_bytes() {
        let invalid_header = Bytes::from_static(&[0, 0, 0, 1, 0xff, 0xff, 0, 0, 0, 0, 0, 0]);
        let error = chunk_mrt_record(&mut Cursor::new(invalid_header.clone())).unwrap_err();
        assert_eq!(error.bytes.as_deref(), Some(invalid_header.as_ref()));

        let header = CommonHeader {
            timestamp: 1,
            microsecond_timestamp: None,
            entry_type: EntryType::BGP,
            entry_subtype: 7,
            length: 5,
        };
        let mut wire = BytesMut::new();
        wire.put_slice(&header.encode());
        wire.put_slice(&[1, 2]);
        let error = chunk_mrt_record(&mut Cursor::new(wire.clone().freeze())).unwrap_err();
        assert_eq!(error.bytes.as_deref(), Some(wire.as_ref()));
    }

    /// A record of type 0x7777 whose 20-byte body reads as a plausible common
    /// header (timestamp 1, type BGP, subtype 7, length 32), so a reader that
    /// skips only the 12 header bytes would treat the body as the next record.
    fn unknown_type_record() -> Vec<u8> {
        let mut wire = BytesMut::new();
        wire.put_u32(946_684_800);
        wire.put_u16(0x7777);
        wire.put_u16(0);
        wire.put_u32(20);
        wire.put_slice(&[0, 0, 0, 1, 0, 5, 0, 7, 0, 0, 0, 32]);
        wire.put_slice(&[0xaa; 8]);
        wire.to_vec()
    }

    fn keepalive_record() -> (CommonHeader, Vec<u8>) {
        let body = vec![0, 1, 192, 0, 2, 1, 0, 2, 192, 0, 2, 2];
        let header = CommonHeader {
            timestamp: 946_684_801,
            microsecond_timestamp: None,
            entry_type: EntryType::BGP,
            entry_subtype: 7,
            length: body.len() as u32,
        };
        let mut wire = header.encode().to_vec();
        wire.extend_from_slice(&body);
        (header, wire)
    }

    #[test]
    fn chunk_skips_body_of_unknown_entry_type() {
        let unknown = unknown_type_record();
        let (next_header, next_wire) = keepalive_record();
        let mut wire = unknown.clone();
        wire.extend_from_slice(&next_wire);
        let mut cursor = Cursor::new(wire);

        let error = chunk_mrt_record(&mut cursor).unwrap_err();
        assert!(
            matches!(&error.error, ParserError::ParseError(msg) if msg.contains("entry type")),
            "unexpected error: {}",
            error.error
        );
        assert_eq!(error.bytes.as_deref(), Some(unknown.as_slice()));
        assert_eq!(cursor.position(), unknown.len() as u64);

        let next = chunk_mrt_record(&mut cursor).unwrap();
        assert_eq!(next.common_header, next_header);
        assert!(matches!(
            next.parse().unwrap().message,
            MrtMessage::LegacyBgp(LegacyBgp::Message(LegacyBgpMessage {
                bgp_message: BgpMessage::KeepAlive,
                ..
            }))
        ));
        assert!(matches!(
            chunk_mrt_record(&mut cursor).unwrap_err().error,
            ParserError::EofExpected
        ));
    }

    #[test]
    fn chunk_skips_body_of_et_header_with_short_length() {
        let mut wire = BytesMut::new();
        wire.put_u32(1);
        wire.put_u16(EntryType::BGP4MP_ET as u16);
        wire.put_u16(4);
        wire.put_u32(2);
        wire.put_slice(&[0xaa; 2]);
        let rejected = wire.to_vec();
        let (next_header, next_wire) = keepalive_record();
        wire.put_slice(&next_wire);
        let mut cursor = Cursor::new(wire.to_vec());

        let error = chunk_mrt_record_with_context(&mut cursor).unwrap_err();
        assert!(matches!(error.error, ParserError::ParseError(_)));
        assert!(error.record_consumed);
        assert_eq!(error.bytes.as_deref(), Some(rejected.as_slice()));
        assert_eq!(
            chunk_mrt_record(&mut cursor).unwrap().common_header,
            next_header
        );
    }

    #[test]
    fn chunk_reports_truncated_body_of_unknown_entry_type() {
        let unknown = unknown_type_record();
        let truncated = &unknown[..unknown.len() - 5];
        let mut cursor = Cursor::new(truncated.to_vec());

        let error = chunk_mrt_record_with_context(&mut cursor).unwrap_err();
        assert!(matches!(
            &error.error,
            ParserError::IoError(io_error) if io_error.kind() == std::io::ErrorKind::UnexpectedEof
        ));
        assert!(error.common_header.is_none());
        assert!(!error.record_consumed);
        assert_eq!(error.bytes.as_deref(), Some(truncated));
        assert!(matches!(
            chunk_mrt_record(&mut cursor).unwrap_err().error,
            ParserError::EofExpected
        ));
    }

    #[test]
    fn chunk_reports_oversized_length_without_reading_body() {
        let mut wire = BytesMut::new();
        wire.put_u32(1);
        wire.put_u16(EntryType::BGP as u16);
        wire.put_u16(7);
        wire.put_u32(MAX_MRT_MESSAGE_LEN + 1);
        wire.put_slice(&[0xaa; 32]);
        let mut cursor = Cursor::new(wire.to_vec());

        let error = chunk_mrt_record(&mut cursor).unwrap_err();
        assert!(matches!(
            error.error,
            ParserError::OversizedRecord { length } if length == MAX_MRT_MESSAGE_LEN + 1
        ));
        assert_eq!(error.bytes.as_deref(), Some(&wire[..12]));
        assert_eq!(cursor.position(), 12);
    }

    #[test]
    fn chunk_reports_oversized_length_for_unknown_entry_type() {
        let mut wire = BytesMut::new();
        wire.put_u32(1);
        wire.put_u16(0x7777);
        wire.put_u16(0);
        wire.put_u32(u32::MAX);
        wire.put_slice(&[0xaa; 32]);
        let mut cursor = Cursor::new(wire.to_vec());

        let error = chunk_mrt_record(&mut cursor).unwrap_err();
        assert!(matches!(
            error.error,
            ParserError::OversizedRecord { length: u32::MAX }
        ));
        assert_eq!(error.bytes.as_deref(), Some(&wire[..12]));
        assert_eq!(cursor.position(), 12);
    }
}
