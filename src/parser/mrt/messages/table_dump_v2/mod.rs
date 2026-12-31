pub(crate) mod geo_peer_table;
pub(crate) mod peer_index_table;
mod rib_afi_entries;

use crate::error::ParserError;
use crate::messages::table_dump_v2::geo_peer_table::parse_geo_peer_table;
use crate::messages::table_dump_v2::peer_index_table::parse_peer_index_table;
use crate::messages::table_dump_v2::rib_afi_entries::parse_rib_afi_entries;
pub(crate) use crate::messages::table_dump_v2::rib_afi_entries::{
    parse_rib_generic_entries, rib_entry_min_len, validate_rib_afi_entry_frames,
};
use crate::models::*;
#[cfg(test)]
use bytes::BufMut;
use bytes::Bytes;
use std::convert::TryFrom;

/// Parse TABLE_DUMP V2 format MRT message.
///
/// RFC: <https://www.rfc-editor.org/rfc/rfc6396#section-4.3>
///
/// Subtypes include
/// 1. PEER_INDEX_TABLE
/// 2. RIB_IPV4_UNICAST
/// 3. RIB_IPV4_MULTICAST
/// 4. RIB_IPV6_UNICAST
/// 5. RIB_IPV6_MULTICAST
/// 6. RIB_GENERIC
/// 7. GEO_PEER_TABLE
///
pub fn parse_table_dump_v2_message(
    sub_type: u16,
    mut input: Bytes,
) -> Result<TableDumpV2Message, ParserError> {
    let v2_type: TableDumpV2Type = TableDumpV2Type::try_from(sub_type)?;

    let msg: TableDumpV2Message = match v2_type {
        TableDumpV2Type::PeerIndexTable => {
            // peer index table type
            TableDumpV2Message::PeerIndexTable(parse_peer_index_table(&mut input)?)
        }
        TableDumpV2Type::RibGeneric | TableDumpV2Type::RibGenericAddPath => {
            TableDumpV2Message::RibGeneric(parse_rib_generic_entries(&mut input, v2_type)?)
        }
        TableDumpV2Type::GeoPeerTable => {
            TableDumpV2Message::GeoPeerTable(parse_geo_peer_table(&mut input)?)
        }
        // The remaining subtypes are the eight RIB_AFI variants.
        _ => TableDumpV2Message::RibAfi(parse_rib_afi_entries(&mut input, v2_type)?),
    };

    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rib_generic_truncated_and_unassigned_subtype_rejected() {
        // An empty RIB_GENERIC body (subtype 6) is truncated.
        let msg = parse_table_dump_v2_message(6, Bytes::new());
        assert!(msg.is_err());

        // Subtype 13 is not a registered TABLE_DUMP_V2 subtype.
        let msg = parse_table_dump_v2_message(13, Bytes::new());
        assert!(msg.is_err());
    }

    #[test]
    fn test_geo_peer_table_parsing() {
        // Test GeoPeerTable (subtype 7) parsing path
        // Create minimal valid GeoPeerTable bytes
        let mut bytes = bytes::BytesMut::new();

        // Collector BGP ID (4 bytes)
        bytes.put_u32(0x01020304);

        // View name length (2 bytes) and name (0 bytes for empty string)
        bytes.put_u16(0);

        // Collector coordinates (8 bytes)
        bytes.put_f32(0.0); // latitude
        bytes.put_f32(0.0); // longitude

        // Peer count (2 bytes) - 0 peers
        bytes.put_u16(0);

        let bytes = bytes.freeze();
        let result = parse_table_dump_v2_message(7, bytes);
        assert!(result.is_ok());

        if let Ok(TableDumpV2Message::GeoPeerTable(geo_table)) = result {
            assert_eq!(geo_table.view_name, "");
            assert_eq!(geo_table.geo_peers.len(), 0);
        } else {
            panic!("Expected GeoPeerTable message");
        }
    }
}
