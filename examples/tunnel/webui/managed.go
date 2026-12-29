package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
)

const pullDomain = "qtcp-pull-v1\x00"
const configDomain = "qtcp-config-v1\x00"

type managedConfig struct {
	Fingerprint string `json:"fingerprint"`
	Nonce       string `json:"nonce"`
	Status      string `json:"status"`
	Config      string `json:"config"`
}
type signedConfig struct {
	PublicKey string `json:"public_key"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

func managedIdentity(db *sql.DB) (ed25519.PrivateKey, error) {
	tx, e := db.Begin()
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	if _, e = tx.Exec(`CREATE TABLE IF NOT EXISTS controller_identity(id INTEGER PRIMARY KEY CHECK(id=1),seed BLOB NOT NULL);
 CREATE TABLE IF NOT EXISTS managed_fec(node_id INTEGER PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,key BLOB NOT NULL)`); e != nil {
		return nil, e
	}
	var seed []byte
	e = tx.QueryRow("SELECT seed FROM controller_identity WHERE id=1").Scan(&seed)
	if e == sql.ErrNoRows {
		seed = make([]byte, 32)
		if _, e = rand.Read(seed); e != nil {
			return nil, e
		}
		_, e = tx.Exec("INSERT INTO controller_identity(id,seed) VALUES(1,?)", seed)
	}
	if e != nil {
		return nil, e
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("invalid controller seed")
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	return ed25519.NewKeyFromSeed(seed), nil
}
func fingerprintOf(spki []byte) string {
	h := sha256.Sum256(spki)
	return "SHA256:" + raw64.EncodeToString(h[:])
}
func controllerFingerprint(key ed25519.PrivateKey) string {
	spki, _ := x509.MarshalPKIXPublicKey(key.Public())
	return fingerprintOf(spki)
}
func signConfig(key ed25519.PrivateKey, p managedConfig) (signedConfig, error) {
	data, e := json.Marshal(p)
	if e != nil {
		return signedConfig{}, e
	}
	spki, e := x509.MarshalPKIXPublicKey(key.Public())
	if e != nil {
		return signedConfig{}, e
	}
	return signedConfig{raw64.EncodeToString(spki), raw64.EncodeToString(data), raw64.EncodeToString(ed25519.Sign(key, append([]byte(configDomain), data...)))}, nil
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
 WHERE s.node_id<>t.node_id AND (s.node_id=? OR t.node_id=?) AND ns.registration='approved' AND nt.registration='approved' AND ns.fingerprint<>'' AND nt.fingerprint<>'' AND nt.protocol='h2' AND nt.listen_port>0`, self.ID, self.ID)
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
	var b bytes.Buffer
	incoming := false
	for _, k := range keys {
		if k.target == self.ID {
			incoming = true
			break
		}
	}
	if incoming {
		key, e := managedFEC(ctx, tx, self.ID)
		if e != nil {
			return "", e
		}
		fmt.Fprintf(&b, "[listen]\nprotocol = \"h2\"\nport = %d\ntransparent = true\n", self.ListenPort)
		if local := listenerFamily(self); local != "" {
			fmt.Fprintf(&b, "local_ip = %q\n", local)
		}
		fmt.Fprintf(&b, "[listen.tuning]\nfec_key = %q\n", key)
		for _, k := range keys {
			if k.target != self.ID {
				continue
			}
			n, e := scanNode(tx.QueryRowContext(ctx, nodeSelect+" WHERE n.id=?", k.source))
			if e != nil {
				return "", e
			}
			ports := make([]int, 0, len(grants[k]))
			for p := range grants[k] {
				ports = append(ports, p)
			}
			sort.Ints(ports)
			p, _ := json.Marshal(ports)
			fmt.Fprintf(&b, "\n[clients.node_%d]\nfingerprint = %q\nports = %s\n", n.ID, n.Fingerprint, p)
			if len(udpGrants[k]) > 0 {
				fmt.Fprintf(&b, "udp_ports = %s\n", sortedPorts(udpGrants[k]))
			}
		}
	}
	for _, k := range keys {
		if k.source != self.ID {
			continue
		}
		n, e := scanNode(tx.QueryRowContext(ctx, nodeSelect+" WHERE n.id=?", k.target))
		if e != nil {
			return "", e
		}
		address := wireAddress(n)
		if address == "" || n.VirtualIP == "" {
			continue
		}
		key, e := managedFEC(ctx, tx, n.ID)
		if e != nil {
			return "", e
		}
		fmt.Fprintf(&b, "\n[peers.node_%d]\nprotocol = \"h2\"\npeer = %q\nport = %d\nvirtual_ip = %q\n", n.ID, address, n.ListenPort, n.VirtualIP)
		if len(udpGrants[k]) > 0 {
			fmt.Fprintf(&b, "udp_ports = %s\n", sortedPorts(udpGrants[k]))
		}
		fmt.Fprintf(&b, "[peers.node_%d.tls]\nserver_fingerprint = %q\n[peers.node_%d.tuning]\nfec_key = %q\n", n.ID, n.Fingerprint, n.ID, key)
	}
	return b.String(), nil
}
func (a *app) pullConfig(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(a.controllerKey) != ed25519.PrivateKeySize {
		fail(w, 403, "配置拉取需要 HTTPS")
		return
	}
	var proof enrollmentProof
	if !decode(w, r, &proof) {
		return
	}
	nonce, e := raw64.DecodeString(proof.Nonce)
	if e != nil || len(nonce) != 32 {
		fail(w, 400, "挑战无效")
		return
	}
	spki, e := raw64.DecodeString(proof.PublicKey)
	if e != nil || len(spki) > 128 {
		fail(w, 400, "公钥无效")
		return
	}
	pub, e := x509.ParsePKIXPublicKey(spki)
	key, ok := pub.(ed25519.PublicKey)
	if e != nil || !ok {
		fail(w, 400, "公钥无效")
		return
	}
	canonical, _ := x509.MarshalPKIXPublicKey(key)
	if !bytes.Equal(spki, canonical) {
		fail(w, 400, "公钥编码无效")
		return
	}
	payload, e := raw64.DecodeString(proof.Payload)
	if e != nil || !bytes.Equal(payload, []byte("{}")) {
		fail(w, 400, "请求无效")
		return
	}
	sig, e := raw64.DecodeString(proof.Signature)
	if e != nil || len(sig) != 64 || !ed25519.Verify(key, append(append([]byte(pullDomain), nonce...), payload...), sig) {
		fail(w, 401, "身份验证失败")
		return
	}
	if !a.consumeNonce(proof.Nonce) {
		fail(w, 401, "挑战已过期或使用")
		return
	}
	fp := fingerprintOf(spki)
	tx, e := a.db.BeginTx(r.Context(), nil)
	if e != nil {
		dbError(w, e)
		return
	}
	defer tx.Rollback()
	p := managedConfig{Fingerprint: fp, Nonce: proof.Nonce, Status: "rejected"}
	n, e := scanNode(tx.QueryRowContext(r.Context(), nodeSelect+" WHERE fingerprint=?", fp))
	if e == nil {
		p.Status = n.Registration
		if p.Status == "manual" {
			p.Status = "pending"
		}
		if p.Status == "approved" {
			p.Config, e = buildManagedConfig(r.Context(), tx, n)
			if e != nil {
				dbError(w, e)
				return
			}
		}
	} else if e != sql.ErrNoRows {
		dbError(w, e)
		return
	}
	if e = tx.Commit(); e != nil {
		dbError(w, e)
		return
	}
	signed, e := signConfig(a.controllerKey, p)
	if e != nil {
		dbError(w, e)
		return
	}
	respond(w, 200, signed)
}
