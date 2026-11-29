package netsetup

import (
	"fmt"
	"net/netip"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

const nftTable = "warpsocks"

// applyNFT installs the reserved-byte rewrite for the current endpoint.
//
// WARP routes WireGuard packets by the 3 reserved header bytes (client_id);
// Zero Trust drops packets where they are zero. Kernel WireGuard always
// sends zeros and rejects non-zero values on receive, so:
//
//	output: udp to endpoint      -> bytes 1..3 of the WG message = client_id
//	input:  udp from endpoint    -> bytes 1..3 = 0
//
// WireGuard computes its MACs over zero reserved bytes, so rewriting on the
// wire is transparent. The UDP checksum is updated incrementally (csum type
// inet at offset 6); the kernel skips this for CHECKSUM_PARTIAL skbs, whose
// checksum is computed later over the rewritten payload.
func (n *Net) applyNFT(p Params) error {
	deleteNFT()
	if p.Reserved == nil {
		return nil
	}
	c, err := nftables.New()
	if err != nil {
		return fmt.Errorf("nftables: %w", err)
	}
	t := c.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: nftTable})
	out := c.AddChain(&nftables.Chain{
		Name: "wg_out", Table: t, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityMangle,
	})
	in := c.AddChain(&nftables.Chain{
		Name: "wg_in", Table: t, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookInput, Priority: nftables.ChainPriorityMangle,
	})

	ep := p.Endpoint.Addr().Unmap()
	port := p.Endpoint.Port()
	c.AddRule(&nftables.Rule{Table: t, Chain: out, Exprs: rewriteExprs(ep, port, true, p.Reserved[:])})
	c.AddRule(&nftables.Rule{Table: t, Chain: in, Exprs: rewriteExprs(ep, port, false, []byte{0, 0, 0})})
	if err := c.Flush(); err != nil {
		return fmt.Errorf("install nftables rules (host kernel needs nf_tables): %w", err)
	}
	return nil
}

func rewriteExprs(ep netip.Addr, port uint16, outbound bool, value []byte) []expr.Any {
	nfproto := byte(unix.NFPROTO_IPV4)
	addrOff, addrLen := uint32(16), uint32(4) // ip daddr
	if !outbound {
		addrOff = 12 // ip saddr
	}
	if !ep.Is4() {
		nfproto = unix.NFPROTO_IPV6
		addrLen = 16
		addrOff = 24 // ip6 daddr
		if !outbound {
			addrOff = 8 // ip6 saddr
		}
	}
	portOff := uint32(2) // udp dport
	if !outbound {
		portOff = 0 // udp sport
	}
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{nfproto}},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_UDP}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: addrOff, Len: addrLen},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ep.AsSlice()},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: portOff, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(port)},
		&expr.Immediate{Register: 1, Data: value},
		&expr.Payload{
			OperationType:  expr.PayloadWrite,
			SourceRegister: 1,
			Base:           expr.PayloadBaseTransportHeader,
			Offset:         9, // 8-byte UDP header + WG message type byte
			Len:            3,
			CsumType:       expr.CsumTypeInet,
			CsumOffset:     6, // UDP checksum
		},
	}
}

func deleteNFT() {
	c, err := nftables.New()
	if err != nil {
		return
	}
	tables, err := c.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return
	}
	for _, t := range tables {
		if t.Name == nftTable {
			c.DelTable(t)
			_ = c.Flush()
			return
		}
	}
}

// NFTRules lists the installed rule count per chain (diagnostics).
func NFTRules() (map[string]int, error) {
	c, err := nftables.New()
	if err != nil {
		return nil, err
	}
	t := &nftables.Table{Family: nftables.TableFamilyINet, Name: nftTable}
	chains, err := c.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	for _, ch := range chains {
		if ch.Table.Name != nftTable {
			continue
		}
		rules, err := c.GetRules(t, ch)
		if err != nil {
			return nil, err
		}
		out[ch.Name] = len(rules)
	}
	return out, nil
}
