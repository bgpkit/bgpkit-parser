# BGP-LS NLRI fixtures (RFC 9552)

These are small, reviewable NLRI byte vectors for the RFC 9552 base BGP-LS
types, plus repeated-address and next-hop vectors. They were generated
independently of BGPKIT.

## Generator and provenance

- **Encoder:** GoBGP **v3.37.0**, module `github.com/osrg/gobgp/v3`,
  package `pkg/packet/bgp`.
- **Upstream:** <https://github.com/osrg/gobgp/tree/v3.37.0>.
- **License:** GoBGP is Apache-2.0. The fixtures contain only protocol bytes
  produced by running the generator below; no GoBGP source is copied into
  this repository.
- **Independence:** GoBGP was used only to serialize the NLRI bytes. The BGP
  UPDATE wrappers used by the Rust tests are assembled from RFC 4271/4760
  fields in `tests/bgp_ls_nlri.rs`; the pcap wrappers used for the tshark
  check are assembled by a separate RFC-derived script. BGPKIT is not used to
  generate an expected value.

### Regenerating

The generator is a single `main.go`. From a scratch directory:

```sh
mkdir bgp-ls-fixture-gen && cd bgp-ls-fixture-gen
go mod init bgp-ls-fixture-gen
go get github.com/osrg/gobgp/v3@v3.37.0
# save the source below as main.go
GOFLAGS=-mod=mod go run . > fixtures.txt
```

Each output line is `name<TAB>octets<TAB>sha256<TAB>lowercase-hex`. Each
`.hex` file holds only the fourth column — the lowercase hex octets — on one
line.

<details>
<summary>Generator source (GoBGP v3.37.0)</summary>

```go
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"

	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
)

func must(data []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return data
}

func dump(name string, data []byte) {
	sum := sha256.Sum256(data)
	fmt.Printf("%s\t%d\t%s\t%s\n", name, len(data), hex.EncodeToString(sum[:]), hex.EncodeToString(data))
}

func nodeDescriptor(asn uint32, area uint32, routerID []byte, tlvType bgp.LsTLVType) bgp.LsTLVNodeDescriptor {
	return bgp.NewLsTLVNodeDescriptor(&bgp.LsNodeDescriptor{
		Asn:         asn,
		OspfAreaID:  area,
		IGPRouterID: string(routerID),
	}, tlvType)
}

func lsNLRI(nlriType bgp.LsNLRIType, identifier uint64) bgp.LsNLRI {
	return bgp.LsNLRI{NLRIType: nlriType, ProtocolID: bgp.LS_PROTOCOL_OSPF_V2, Identifier: identifier}
}

func main() {
	localNode := nodeDescriptor(65000, 1, []byte{10, 0, 0, 1}, bgp.LS_TLV_LOCAL_NODE_DESC)
	node := &bgp.LsAddrPrefix{
		Type: bgp.LS_NLRI_TYPE_NODE,
		NLRI: &bgp.LsNodeNLRI{
			LsNLRI:        lsNLRI(bgp.LS_NLRI_TYPE_NODE, 0x0102030405060708),
			LocalNodeDesc: &localNode,
		},
	}
	dump("node", must(node.Serialize()))

	linkLocal := nodeDescriptor(65000, 1, []byte{10, 0, 0, 1}, bgp.LS_TLV_LOCAL_NODE_DESC)
	linkRemote := nodeDescriptor(65001, 2, []byte{10, 0, 0, 2}, bgp.LS_TLV_REMOTE_NODE_DESC)
	interfacev4 := net.IP{10, 0, 0, 1}
	neighborv4 := net.IP{10, 0, 0, 2}
	link := &bgp.LsAddrPrefix{
		Type: bgp.LS_NLRI_TYPE_LINK,
		NLRI: &bgp.LsLinkNLRI{
			LsNLRI:         lsNLRI(bgp.LS_NLRI_TYPE_LINK, 0x1112131415161718),
			LocalNodeDesc:  &linkLocal,
			RemoteNodeDesc: &linkRemote,
			LinkDesc: bgp.NewLsLinkTLVs(&bgp.LsLinkDescriptor{
				InterfaceAddrIPv4: &interfacev4,
				NeighborAddrIPv4:  &neighborv4,
			}),
		},
	}
	dump("link", must(link.Serialize()))

	prefixLocal := nodeDescriptor(65000, 1, []byte{10, 0, 0, 1}, bgp.LS_TLV_LOCAL_NODE_DESC)
	routeType := &bgp.LsTLVOspfRouteType{
		LsTLV:     bgp.LsTLV{Type: bgp.LS_TLV_OSPF_ROUTE_TYPE, Length: 1},
		RouteType: bgp.LS_OSPF_ROUTE_TYPE_INTRA_AREA,
	}
	reach4 := &bgp.LsTLVIPReachability{
		LsTLV:        bgp.LsTLV{Type: bgp.LS_TLV_IP_REACH_INFO, Length: 4},
		PrefixLength: 24,
		Prefix:       []byte{192, 0, 2},
	}
	prefix4 := &bgp.LsAddrPrefix{
		Type: bgp.LS_NLRI_TYPE_PREFIX_IPV4,
		NLRI: &bgp.LsPrefixV4NLRI{
			LsNLRI:        lsNLRI(bgp.LS_NLRI_TYPE_PREFIX_IPV4, 0x2122232425262728),
			LocalNodeDesc: &prefixLocal,
			PrefixDesc:    []bgp.LsTLVInterface{routeType, reach4},
		},
	}
	dump("prefix4", must(prefix4.Serialize()))

	prefix6Local := nodeDescriptor(65000, 1, []byte{10, 0, 0, 1}, bgp.LS_TLV_LOCAL_NODE_DESC)
	routeType6 := &bgp.LsTLVOspfRouteType{
		LsTLV:     bgp.LsTLV{Type: bgp.LS_TLV_OSPF_ROUTE_TYPE, Length: 1},
		RouteType: bgp.LS_OSPF_ROUTE_TYPE_INTRA_AREA,
	}
	reach6 := &bgp.LsTLVIPReachability{
		LsTLV:        bgp.LsTLV{Type: bgp.LS_TLV_IP_REACH_INFO, Length: 5},
		PrefixLength: 32,
		Prefix:       []byte{0x20, 0x01, 0x0d, 0xb8},
	}
	prefix6 := &bgp.LsAddrPrefix{
		Type: bgp.LS_NLRI_TYPE_PREFIX_IPV6,
		NLRI: &bgp.LsPrefixV6NLRI{
			LsNLRI:        lsNLRI(bgp.LS_NLRI_TYPE_PREFIX_IPV6, 0x3132333435363738),
			LocalNodeDesc: &prefix6Local,
			PrefixDesc:    []bgp.LsTLVInterface{routeType6, reach6},
		},
	}
	dump("prefix6", must(prefix6.Serialize()))

	repeatLocal := nodeDescriptor(65000, 1, []byte{10, 0, 0, 1}, bgp.LS_TLV_LOCAL_NODE_DESC)
	repeatRemote := nodeDescriptor(65001, 2, []byte{10, 0, 0, 2}, bgp.LS_TLV_REMOTE_NODE_DESC)
	repeatLink := &bgp.LsAddrPrefix{
		Type: bgp.LS_NLRI_TYPE_LINK,
		NLRI: &bgp.LsLinkNLRI{
			LsNLRI:         lsNLRI(bgp.LS_NLRI_TYPE_LINK, 0x4142434445464748),
			LocalNodeDesc:  &repeatLocal,
			RemoteNodeDesc: &repeatRemote,
			LinkDesc: []bgp.LsTLVInterface{
				&bgp.LsTLVIPv4InterfaceAddr{LsTLV: bgp.LsTLV{Type: bgp.LS_TLV_IPV4_INTERFACE_ADDR, Length: 4}, IP: net.IP{10, 0, 0, 1}},
				&bgp.LsTLVIPv4InterfaceAddr{LsTLV: bgp.LsTLV{Type: bgp.LS_TLV_IPV4_INTERFACE_ADDR, Length: 4}, IP: net.IP{10, 0, 0, 2}},
				&bgp.LsTLVIPv4NeighborAddr{LsTLV: bgp.LsTLV{Type: bgp.LS_TLV_IPV4_NEIGHBOR_ADDR, Length: 4}, IP: net.IP{10, 0, 0, 3}},
				&bgp.LsTLVIPv4NeighborAddr{LsTLV: bgp.LsTLV{Type: bgp.LS_TLV_IPV4_NEIGHBOR_ADDR, Length: 4}, IP: net.IP{10, 0, 0, 4}},
			},
		},
	}
	dump("link_repeated4", must(repeatLink.Serialize()))

	repeat6Local := nodeDescriptor(65000, 1, []byte{10, 0, 0, 1}, bgp.LS_TLV_LOCAL_NODE_DESC)
	repeat6Remote := nodeDescriptor(65001, 2, []byte{10, 0, 0, 2}, bgp.LS_TLV_REMOTE_NODE_DESC)
	repeat6Link := &bgp.LsAddrPrefix{
		Type: bgp.LS_NLRI_TYPE_LINK,
		NLRI: &bgp.LsLinkNLRI{
			LsNLRI:         lsNLRI(bgp.LS_NLRI_TYPE_LINK, 0x5152535455565758),
			LocalNodeDesc:  &repeat6Local,
			RemoteNodeDesc: &repeat6Remote,
			LinkDesc: []bgp.LsTLVInterface{
				&bgp.LsTLVIPv6InterfaceAddr{LsTLV: bgp.LsTLV{Type: bgp.LS_TLV_IPV6_INTERFACE_ADDR, Length: 16}, IP: net.ParseIP("2001:db8::1")},
				&bgp.LsTLVIPv6InterfaceAddr{LsTLV: bgp.LsTLV{Type: bgp.LS_TLV_IPV6_INTERFACE_ADDR, Length: 16}, IP: net.ParseIP("2001:db8::2")},
				&bgp.LsTLVIPv6NeighborAddr{LsTLV: bgp.LsTLV{Type: bgp.LS_TLV_IPV6_NEIGHBOR_ADDR, Length: 16}, IP: net.ParseIP("2001:db8::3")},
				&bgp.LsTLVIPv6NeighborAddr{LsTLV: bgp.LsTLV{Type: bgp.LS_TLV_IPV6_NEIGHBOR_ADDR, Length: 16}, IP: net.ParseIP("2001:db8::4")},
			},
		},
	}
	dump("link_repeated6", must(repeat6Link.Serialize()))

	// RFC 2545 global + link-local next-hop pair, outside BGP-LS NLRI.
	dump("next_hop_pair", append(net.ParseIP("2001:db8::1").To16(), net.ParseIP("fe80::1").To16()...))
}
```

</details>

## Fixtures

Each `.hex` file contains raw bytes of the encoded object. The four original
files contain a complete NLRI, including the 2-octet NLRI Type and 2-octet
Total NLRI Length. `next_hop_pair.hex` is the 32-octet RFC 2545 address pair
(global `2001:db8::1`, link-local `fe80::1`) used by the next-hop tests.

| Name | Octets | SHA-256 | Expected semantic fields |
|---|---:|---|---|
| `node.hex` | 49 | `28093a8bc08d608682ee538d95eb333a22fe0fedb4e958d33503eb12265d9330` | Node; OSPFv2; ID `0102030405060708`; AS 65000; BGP-LS ID 0; OSPF area 1; IGP Router-ID `0a000001` |
| `link.hex` | 101 | `793ebae36a55bf7139c0addbc7ab2987864ed419418ffc95084e229932d6cbf7` | Link; local AS 65000/area 1/router `10.0.0.1`; remote AS 65001/area 2/router `10.0.0.2`; IPv4 interface `10.0.0.1`; IPv4 neighbor `10.0.0.2` |
| `prefix4.hex` | 62 | `aa3e5ee545fbc2dc71f3eeaa5acb743aa1df44996b6ba321af3bd58e28cc5cb9` | IPv4 Topology Prefix; OSPF route type 1; IP Reachability `192.0.2.0/24` |
| `prefix6.hex` | 63 | `39e74eb2a39b64dd52640620e5a60f93ed2f60ec2d315e576bdf0432d3db1d9d` | IPv6 Topology Prefix; OSPF route type 1; IP Reachability `2001:db8::/32` |
| `link_repeated4.hex` | 117 | `7d696921af2edeac3615d589040f371a7f67d44fe66bfed89a0e63b3d44fde6e` | Link; repeated 259 (`10.0.0.1`, `10.0.0.2`) and 260 (`10.0.0.3`, `10.0.0.4`) |
| `link_repeated6.hex` | 165 | `3d1b7c0b8f1158a365e56d46d9fb17fb3a8244b9314d58bdeafcd8f1894cd536` | Link; repeated 261 (`2001:db8::1`, `::2`) and 262 (`2001:db8::3`, `::4`) |
| `next_hop_pair.hex` | 32 | `ec9f866a5c7d39e4c94005b2dd1ad63440ed6dcb7d63fe2215f0c68ae226afd4` | RFC 2545 global `2001:db8::1` + link-local `fe80::1` |

The IPv6 prefix fixture deliberately uses /32 so a decoder that infers the
family from the prefix length alone would misdecode it as IPv4.

## Wrapper and independent decode

The Rust tests wrap the four NLRI fixtures in:

- `MP_REACH_NLRI`: AFI 16388, SAFI 71, next-hop length 4/16/32, next hop,
  reserved 0, then the NLRI(s).
- `MP_UNREACH_NLRI`: AFI 16388, SAFI 71, then the NLRI(s), no next hop.
- A minimal BGP UPDATE with ORIGIN and 4-octet AS_PATH attributes.
  The wrapper is assembled from RFC 4271/4760 fields in the test helper, not
  by BGPKIT.

Wireshark/tshark **4.2.2** independently decoded every fixture from a
synthetic Ethernet/IPv4/TCP packet carrying the BGP UPDATE. Representative
output:

```text
Address family identifier (AFI): BGP-LS (16388)
Subsequent address family identifier (SAFI): BGP-LS (71)
Next hop: IPv6=2001:db8::1 Link-local=fe80::1
BGP-LS NLRI
    NLRI Type: Node NLRI (1)
    Local Node Descriptors TLV
        Autonomous System TLV
        BGP-LS Identifier TLV
            BGP-LS ID: 0 (0x00000000)
        IGP Router-ID
```

```text
Next hop: 10.0.0.1
NLRI Type: Link NLRI (2)
    Local Node Descriptors TLV ... IGP Router-ID
    Remote Node Descriptors TLV ... IGP Router-ID
    IPv4 interface address TLV: 10.0.0.1
    IPv4 interface address TLV: 10.0.0.2
    IPv4 neighbor address TLV: 10.0.0.3
    IPv4 neighbor address TLV: 10.0.0.4
```

```text
Next hop: 10.0.0.1
NLRI Type: IPv6 Topology Prefix NLRI (4)
    Local Node Descriptors TLV ... IGP Router-ID
    OSPF Route Type: Intra-Area (1)
    Reachability prefix length: 32
    Reachability prefix: 2001:db8::
```

The pcap is reproducible from the same bytes; it is not stored to keep the
repository fixture set small. The pcap was built by an RFC-derived script
using Ethernet/IPv4/TCP and BGP UPDATE fields, not by BGPKIT.

Per-fixture tshark 4.2.2 observations (one pcap per fixture):

| pcap | Independently decoded fields |
|---|---|
| `node.pcap` | Node NLRI (1); Local Node Descriptors with AS, BGP-LS ID 0 and IGP Router-ID; next hop 10.0.0.1 |
| `link.pcap` | Link NLRI (2); local and remote node descriptors; IPv4 interface 10.0.0.1; IPv4 neighbor 10.0.0.2 |
| `prefix4.pcap` | IPv4 Topology Prefix NLRI (3); OSPF Route Type Intra-Area (1); reachability /24 192.0.2.0 |
| `prefix6.pcap` | IPv6 Topology Prefix NLRI (4); OSPF Route Type Intra-Area (1); reachability /32 2001:db8:: |
| `link_repeated4.pcap` | Link NLRI (2); two IPv4 interface TLVs (10.0.0.1, 10.0.0.2) and two IPv4 neighbor TLVs (10.0.0.3, 10.0.0.4) |
| `link_repeated6.pcap` | Link NLRI (2); two IPv6 interface TLVs (2001:db8::1, ::2) and two IPv6 neighbor TLVs (::3, ::4) |
| `node_next_hop_pair.pcap` | Node NLRI (1); next hop `IPv6=2001:db8::1 Link-local=fe80::1` |

## Independence boundary

The independent evidence covers encoder/decoder interoperability at the wire
format level: GoBGP **encoded** the NLRI bytes, and tshark **decoded** the
complete UPDATE wrappers. No live BGP/BMP routing-session interoperability is
claimed or required.

## Negative inputs

Malformed vectors (wrong container type, missing container, duplicate Node
Descriptor sub-TLV, duplicate unknown Node Descriptor type, multi-ID or
duplicate MT-ID, truncated NLRI, non-zero trailing prefix bits, a malformed
NLRI adjacent to a valid one, unsupported NLRI type, SAFI 72, ADD-PATH, and
missing next hop) are constructed directly in `tests/bgp_ls_nlri.rs` from RFC
fields. They are not generated by BGPKIT.

## Limitations

- GoBGP serializes Node Descriptor sub-TLVs in ascending type order; the
  fixtures therefore do not exercise unordered valid input. BGPKIT parses
  unordered descriptors permissively and encodes canonically.
- GoBGP's helper always includes the deprecated BGP-LS Identifier (513); the
  fixtures retain BGP-LS ID 0.
- The repeated-address vectors use GoBGP's TLV serializer with manually
  constructed TLV lists; they are not captured from a live session.
- The fixture set does not cover BGP-LS-VPN (SAFI 72), ADD-PATH BGP-LS, types
  5-7, or the BGP-LS Attribute.
