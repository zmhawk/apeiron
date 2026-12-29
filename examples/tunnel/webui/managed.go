package main

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

const configDomain = "apeiron-config-v3\x00"

type managedConfig struct {
	ID          int64  `json:"id"`
	Fingerprint string `json:"fingerprint"`
	Nonce       string `json:"nonce"`
	Status      string `json:"status"`
	Config      string `json:"config,omitempty"`
	Revision    string `json:"revision"`
	Unchanged   bool   `json:"unchanged"`
}
type signedConfig struct {
	PublicKey string `json:"public_key"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

func managedIdentity(db *sql.DB) (*mldsa.PrivateKey, error) {
	tx, e := db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	if _, e = tx.Exec(`CREATE TABLE IF NOT EXISTS controller_identity_mldsa87(id INTEGER PRIMARY KEY CHECK(id=1),seed BLOB NOT NULL);
 CREATE TABLE IF NOT EXISTS managed_fec(node_id INTEGER PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,key BLOB NOT NULL)`); e != nil {
		return nil, e
	}
	var seed []byte
	e = tx.QueryRow("SELECT seed FROM controller_identity_mldsa87 WHERE id=1").Scan(&seed)
	if e == sql.ErrNoRows {
		key, err := mldsa.GenerateKey(mldsa.MLDSA87())
		if err != nil {
			return nil, err
		}
		seed = key.Bytes()
		_, e = tx.Exec("INSERT INTO controller_identity_mldsa87(id,seed) VALUES(1,?)", seed)
	}
	if e != nil {
		return nil, e
	}
	if len(seed) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("invalid controller seed")
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
}
func fingerprintOf(spki []byte) string {
	h := sha512.Sum512(spki)
	return "SHA512:" + raw64.EncodeToString(h[:])
}
func validDigest(value string) bool {
	if !strings.HasPrefix(value, "SHA512:") {
		return false
	}
	decoded, err := raw64.DecodeString(strings.TrimPrefix(value, "SHA512:"))
	return err == nil && len(decoded) == 64 && "SHA512:"+raw64.EncodeToString(decoded) == value
}
func configRevision(id int64, status, config string) string {
	h := sha512.New()
	h.Write([]byte("apeiron-config-revision-v1\x00"))
	var idBytes [8]byte
	binary.BigEndian.PutUint64(idBytes[:], uint64(id))
	h.Write(idBytes[:])
	h.Write([]byte(status))
	h.Write([]byte{0})
	h.Write([]byte(config))
	return "SHA512:" + raw64.EncodeToString(h.Sum(nil))
}
func controllerFingerprint(key *mldsa.PrivateKey) string {
	spki, _ := x509.MarshalPKIXPublicKey(key.Public())
	return fingerprintOf(spki)
}
func signConfig(key *mldsa.PrivateKey, p managedConfig) (signedConfig, error) {
	data, e := json.Marshal(p)
	if e != nil {
		return signedConfig{}, e
	}
	spki, e := x509.MarshalPKIXPublicKey(key.Public())
	if e != nil {
		return signedConfig{}, e
	}
	sig, e := key.Sign(nil, append([]byte(configDomain), data...), nil)
	if e != nil {
		return signedConfig{}, e
	}
	return signedConfig{raw64.EncodeToString(spki), raw64.EncodeToString(data), raw64.EncodeToString(sig)}, nil
}
func managedFEC(ctx context.Context, tx *sql.Tx, id int64) (string, error) {
	var key []byte
	e := tx.QueryRowContext(ctx, "SELECT key FROM managed_fec WHERE node_id=?", id).Scan(&key)
	if e == sql.ErrNoRows {
		key = make([]byte, 32)
		if _, e = rand.Read(key); e != nil {
			return "", e
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO managed_fec(node_id,key) VALUES(?,?)", id, key)
	}
	if e != nil {
		return "", e
	}
	if len(key) != 32 {
		return "", fmt.Errorf("invalid FEC key")
	}
	return hex.EncodeToString(key), nil
}
func wireAddress(n Node) string {
	for _, family := range []bool{true, false} {
		for _, a := range n.Addresses {
			ip, e := netip.ParseAddr(a)
			if e == nil && ip.Zone() == "" && ip.Is4() == family {
				return ip.String()
			}
		}
	}
	return ""
}

func listenerFamily(n Node) string {
	var v4, v6 bool
	for _, a := range n.Addresses {
		ip, e := netip.ParseAddr(a)
		if e != nil || ip.Zone() != "" {
			continue
		}
		if ip.Is4() {
			v4 = true
		} else {
			v6 = true
		}
	}
	// Bind the selected address family, not the public NAT address.
	if v4 && !v6 {
		return "0.0.0.0"
	}
	if v6 && !v4 {
		return "::"
	}
	return ""
}

// Compute only the authenticated node's effective routes; overlapping ACLs
// union permitted ports, never grant on the basis of a display name.
func sortedPorts(ports map[int]bool) string {
	p := make([]int, 0, len(ports))
	for port := range ports {
		p = append(p, port)
	}
	sort.Ints(p)
	encoded, _ := json.Marshal(p)
	return string(encoded)
}
func buildManagedConfig(ctx context.Context, tx *sql.Tx, self Node) (string, error) {
	type pair struct{ source, target int64 }
	grants := map[pair]map[int]bool{}
	udpGrants := map[pair]map[int]bool{}
	rows, e := tx.QueryContext(ctx, `SELECT s.node_id,t.node_id,a.ports,a.udp_ports FROM transparent_access a JOIN transparent_sources s ON s.access_id=a.id JOIN transparent_targets t ON t.access_id=a.id JOIN nodes ns ON ns.id=s.node_id JOIN nodes nt ON nt.id=t.node_id
 WHERE s.node_id<>t.node_id AND (s.node_id=? OR t.node_id=?) AND ns.registration='approved' AND nt.registration='approved' AND ns.fingerprint<>'' AND nt.fingerprint<>'' AND nt.protocol='h2'`, self.ID, self.ID)
	if e != nil {
		return "", e
	}
	for rows.Next() {
		var k pair
		var raw, rawUDP string
		if e = rows.Scan(&k.source, &k.target, &raw, &rawUDP); e != nil {
			rows.Close()
			return "", e
		}
		for i, raw := range []string{raw, rawUDP} {
			var ports []int
			if e = json.Unmarshal([]byte(raw), &ports); e != nil {
				rows.Close()
				return "", e
			}
			selected := grants
			if i == 1 {
				selected = udpGrants
			}
			if selected[k] == nil {
				selected[k] = map[int]bool{}
			}
			for _, p := range ports {
				if p < 1 || p > 65535 {
					rows.Close()
					return "", fmt.Errorf("invalid stored ACL")
				}
				selected[k][p] = true
			}
		}
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return "", e
	}
	keys := make([]pair, 0, len(grants))
	for k := range grants {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].source != keys[j].source {
			return keys[i].source < keys[j].source
		}
		return keys[i].target < keys[j].target
	})
	// Choose the transport direction independently of the ACL direction.
	// Prefer a direct dial to the target; if only the source can accept,
	// the target registers reverse streams on its authenticated outbound H2.
	type plan struct {
		node                Node
		direct              bool
		ports, udp, reverse map[int]bool
	}
	clients, peers := map[int64]*plan{}, map[int64]*plan{}
	get := func(plans map[int64]*plan, n Node) *plan {
		if plans[n.ID] == nil {
			plans[n.ID] = &plan{node: n, ports: map[int]bool{}, udp: map[int]bool{}, reverse: map[int]bool{}}
		}
		return plans[n.ID]
	}
	merge := func(dst, src map[int]bool) {
		for p := range src {
			dst[p] = true
		}
	}
	canListen := func(n Node) bool { return n.Protocol == "h2" && n.ListenPort > 0 && wireAddress(n) != "" }
	for _, k := range keys {
		otherID := k.source
		if k.source == self.ID {
			otherID = k.target
		}
		n, err := scanNode(tx.QueryRowContext(ctx, nodeSelect+" WHERE n.id=?", otherID))
		if err != nil {
			return "", err
		}
		source, target := self, n
		if k.target == self.ID {
			source, target = n, self
		}
		if target.VirtualIP == "" {
			continue
		}
		if canListen(target) {
			if self.ID == source.ID {
				p := get(peers, target)
				p.direct = true
				merge(p.udp, udpGrants[k])
			} else {
				p := get(clients, source)
				merge(p.ports, grants[k])
				merge(p.udp, udpGrants[k])
			}
		} else if canListen(source) && target.Protocol == "h2" && len(grants[k]) > 0 {
			// Reverse TCP is per port. UDP still needs a direct ingress.
			if self.ID == source.ID {
				merge(get(clients, target).reverse, grants[k])
			} else {
				merge(get(peers, source).reverse, grants[k])
			}
		}
	}
	ids := func(plans map[int64]*plan) []int64 {
		out := make([]int64, 0, len(plans))
		for id := range plans {
			out = append(out, id)
		}
		sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
		return out
	}
	var b bytes.Buffer
	if len(clients) > 0 {
		key, e := managedFEC(ctx, tx, self.ID)
		if e != nil {
			return "", e
		}
		fmt.Fprintf(&b, "[listen]\nprotocol = \"h2\"\nport = %d\ntransparent = true\n", self.ListenPort)
		if local := listenerFamily(self); local != "" {
			fmt.Fprintf(&b, "local_ip = %q\n", local)
		}
		fmt.Fprintf(&b, "[listen.tuning]\nfec_key = %q\n", key)
		for _, id := range ids(clients) {
			p := clients[id]
			fmt.Fprintf(&b, "\n[clients.node_%d]\nfingerprint = %q\nports = %s\n", id, p.node.Fingerprint, sortedPorts(p.ports))
			if len(p.udp) > 0 {
				fmt.Fprintf(&b, "udp_ports = %s\n", sortedPorts(p.udp))
			}
			if len(p.reverse) > 0 {
				fmt.Fprintf(&b, "reverse_ip = %q\nreverse_ports = %s\n", p.node.VirtualIP, sortedPorts(p.reverse))
			}
		}
	}
	for _, id := range ids(peers) {
		p := peers[id]
		n := p.node
		key, e := managedFEC(ctx, tx, id)
		if e != nil {
			return "", e
		}
		fmt.Fprintf(&b, "\n[peers.node_%d]\nprotocol = \"h2\"\npeer = %q\nport = %d\n", id, wireAddress(n), n.ListenPort)
		if p.direct {
			fmt.Fprintf(&b, "virtual_ip = %q\n", n.VirtualIP)
		}
		if len(p.udp) > 0 {
			fmt.Fprintf(&b, "udp_ports = %s\n", sortedPorts(p.udp))
		}
		if len(p.reverse) > 0 {
			fmt.Fprintf(&b, "reverse_ports = %s\n", sortedPorts(p.reverse))
		}
		fmt.Fprintf(&b, "[peers.node_%d.tls]\nserver_fingerprint = %q\n[peers.node_%d.tuning]\nfec_key = %q\n", id, n.Fingerprint, id, key)
	}
	return b.String(), nil
}
