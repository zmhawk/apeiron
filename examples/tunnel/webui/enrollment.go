package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

const pollDomain = "apeiron-poll-v3\x00"
const nonceTTL = 2 * time.Minute
const maxPending = 128
const maxPendingPerSource = 8
const pendingTTL = 24 * time.Hour

func migrateEnrollment(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.Query("PRAGMA table_info(nodes)")
	if err != nil {
		return err
	}
	known := map[string]bool{}
	for rows.Next() {
		var id, nn, pk int
		var name, typ string
		var def any
		if err = rows.Scan(&id, &name, &typ, &nn, &def, &pk); err != nil {
			rows.Close()
			return err
		}
		known[name] = true
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, c := range []struct{ name, def string }{
		{"registration", "TEXT NOT NULL DEFAULT 'manual' CHECK(registration IN ('manual','pending','approved','rejected'))"},
		{"last_seen", "TEXT NOT NULL DEFAULT ''"},
		{"enrollment_source", "TEXT NOT NULL DEFAULT ''"},
		{"version", "TEXT NOT NULL DEFAULT ''"},
		{"reported_addresses", "TEXT NOT NULL DEFAULT '[]'"},
		{"reported_listen_port", "INTEGER NOT NULL DEFAULT 0 CHECK(reported_listen_port BETWEEN 0 AND 65535)"},
		{"reported_protocol", "TEXT NOT NULL DEFAULT '' CHECK(reported_protocol IN ('','tcp','h2'))"},
	} {
		if !known[c.name] {
			if _, err = tx.Exec("ALTER TABLE nodes ADD COLUMN " + c.name + " " + c.def); err != nil {
				return err
			}
		}
	}
	_, err = tx.Exec(`
 CREATE TRIGGER IF NOT EXISTS registered_fingerprint_immutable BEFORE UPDATE OF fingerprint ON nodes
 WHEN OLD.registration<>'manual' AND NEW.fingerprint<>OLD.fingerprint
 BEGIN SELECT RAISE(ABORT,'registered fingerprint immutable'); END;
 `)
	if err != nil {
		return err
	}
	return tx.Commit()
}

type challengeResponse struct {
	Nonce     string `json:"nonce"`
	ExpiresIn int    `json:"expires_in"`
}
type enrollmentPayload struct {
	Name          string   `json:"name"`
	Addresses     []string `json:"addresses"`
	ListenPort    int      `json:"listen_port"`
	Protocol      string   `json:"protocol"`
	Version       string   `json:"version"`
	KnownRevision string   `json:"known_revision"`
}
type enrollmentProof struct {
	Nonce     string `json:"nonce"`
	PublicKey string `json:"public_key"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

var raw64 = base64.RawStdEncoding.Strict()

// Direct socket source, never a client-controlled forwarding header.
func enrollmentSource(r *http.Request) (string, error) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return "", err
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "", err
	}
	return addr.Unmap().String(), nil
}

// A stateless 32-byte challenge: monotonic issuance time, random bytes,
// and a 128-bit HMAC bound to the socket source. The ephemeral key and
// monotonic epoch are reset together on restart; an outstanding ticket
// from a previous process is invalid. Issuance never reserves a slot.
func challengeMAC(key [32]byte, source string, body []byte) []byte {
	h := hmac.New(sha256.New, key[:])
	h.Write([]byte("apeiron-enrollment-challenge-v1\x00"))
	h.Write([]byte(source))
	h.Write(body)
	return h.Sum(nil)[:16]
}

func (a *app) enrollmentChallenge(w http.ResponseWriter, r *http.Request) {
	var request struct{}
	if !decode(w, r, &request) {
		return
	}
	source, err := enrollmentSource(r)
	if err != nil {
		fail(w, 400, "注册来源无效")
		return
	}
	var ticket [32]byte
	if _, err := rand.Read(ticket[8:16]); err != nil {
		fail(w, 500, "无法生成挑战")
		return
	}
	a.enrollMu.Lock()
	if a.challengeEpoch.IsZero() {
		if _, err := rand.Read(a.challengeKey[:]); err != nil {
			a.enrollMu.Unlock()
			fail(w, 500, "无法生成挑战")
			return
		}
		a.challengeEpoch = time.Now()
	}
	stamp := uint64(time.Since(a.challengeEpoch).Nanoseconds()) + 1
	if stamp <= a.challengeIssued {
		stamp = a.challengeIssued + 1
	}
	a.challengeIssued = stamp
	key := a.challengeKey
	a.enrollMu.Unlock()
	binary.BigEndian.PutUint64(ticket[:8], stamp)
	copy(ticket[16:], challengeMAC(key, source, ticket[:16]))
	respond(w, 200, challengeResponse{raw64.EncodeToString(ticket[:]), int(nonceTTL / time.Second)})
}

func (a *app) verifyNonce(ticket []byte, source string) (uint64, bool) {
	if len(ticket) != 32 {
		return 0, false
	}
	a.enrollMu.Lock()
	key, epoch, latest := a.challengeKey, a.challengeEpoch, a.challengeIssued
	a.enrollMu.Unlock()
	if epoch.IsZero() || !hmac.Equal(ticket[16:], challengeMAC(key, source, ticket[:16])) {
		return 0, false
	}
	stamp := binary.BigEndian.Uint64(ticket[:8])
	now := uint64(time.Since(epoch).Nanoseconds()) + 1
	return stamp, stamp != 0 && stamp <= latest && (stamp > now || now-stamp <= uint64(nonceTTL))
}

// Only admitted, signature-verified identities get replay state. One
// watermark per key; old watermarks expire with their tickets. No global
// anonymous budget, and the same signed poll can never be accepted twice.
func (a *app) consumeNonce(fingerprint string, stamp uint64) bool {
	a.enrollMu.Lock()
	defer a.enrollMu.Unlock()
	now := uint64(time.Since(a.challengeEpoch).Nanoseconds()) + 1
	if stamp <= now && now-stamp > uint64(nonceTTL) {
		return false
	}
	if a.replayed == nil {
		a.replayed = make(map[string]uint64)
	}
	for key, previous := range a.replayed {
		if previous <= now && now-previous > uint64(nonceTTL) {
			delete(a.replayed, key)
		}
	}
	if stamp <= a.replayed[fingerprint] {
		return false
	}
	a.replayed[fingerprint] = stamp
	return true
}

// A canonical RFC 9881 SubjectPublicKeyInfo for ML-DSA-87.
const identitySPKIBytes = 2614

func parseIdentitySPKI(spki []byte) (*mldsa.PublicKey, error) {
	if len(spki) != identitySPKIBytes {
		return nil, fmt.Errorf("invalid ML-DSA-87 SPKI length")
	}
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, err
	}
	key, ok := pub.(*mldsa.PublicKey)
	if !ok || key.Parameters() != mldsa.MLDSA87() {
		return nil, fmt.Errorf("identity must be ML-DSA-87")
	}
	canonical, err := x509.MarshalPKIXPublicKey(key)
	if err != nil || !bytes.Equal(spki, canonical) {
		return nil, fmt.Errorf("non-canonical ML-DSA-87 SPKI")
	}
	return key, nil
}

func (a *app) pollConfig(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || a.controllerKey == nil {
		fail(w, 403, "配置轮询需要 HTTPS")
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
	source, e := enrollmentSource(r)
	if e != nil {
		fail(w, 400, "注册来源无效")
		return
	}
	stamp, valid := a.verifyNonce(nonce, source)
	if !valid {
		fail(w, 401, "挑战无效或已过期")
		return
	}
	spki, e := raw64.DecodeString(proof.PublicKey)
	if e != nil {
		fail(w, 400, "公钥无效")
		return
	}
	key, e := parseIdentitySPKI(spki)
	if e != nil {
		fail(w, 400, "仅支持 ML-DSA-87 公钥")
		return
	}
	payload, e := raw64.DecodeString(proof.Payload)
	if e != nil || len(payload) > 8192 {
		fail(w, 400, "注册数据无效")
		return
	}
	sig, e := raw64.DecodeString(proof.Signature)
	if e != nil || len(sig) != mldsa.MLDSA87().SignatureSize() {
		fail(w, 400, "签名无效")
		return
	}
	signed := append([]byte(pollDomain), nonce...)
	signed = append(signed, payload...)
	if mldsa.Verify(key, signed, sig, nil) != nil {
		fail(w, 401, "公钥身份证明失败")
		return
	}
	var p enrollmentPayload
	d := json.NewDecoder(bytes.NewReader(payload))
	d.DisallowUnknownFields()
	if e = d.Decode(&p); e != nil || d.Decode(new(any)) != io.EOF {
		fail(w, 400, "注册资料无效")
		return
	}
	if p.KnownRevision != "" && !validDigest(p.KnownRevision) {
		fail(w, 400, "配置版本无效")
		return
	}
	n := Node{Name: p.Name, Addresses: p.Addresses, ListenPort: p.ListenPort, Protocol: p.Protocol, Fingerprint: fingerprintOf(spki)}
	if e = n.validate(); e != nil {
		fail(w, 400, e.Error())
		return
	}
	if p.Version, e = cleanText(p.Version, 128, false); e != nil || strings.ContainsAny(p.Version, "\r\n\t") {
		fail(w, 400, "版本无效")
		return
	}
	tx, e := a.db.BeginTx(r.Context(), nil)
	if e != nil {
		dbError(w, e)
		return
	}
	defer tx.Rollback()
	// Auto-enrolled, never-approved nodes are temporary. Preserve any
	// operator-configured node or referenced ACL, even if still pending.
	cutoff := time.Now().UTC().Add(-pendingTTL).Format(time.RFC3339)
	if _, e = tx.ExecContext(r.Context(), `DELETE FROM nodes WHERE registration='pending' AND created_at < ? AND virtual_ip='' AND note=''
  AND NOT EXISTS(SELECT 1 FROM transparent_sources WHERE node_id=nodes.id)
  AND NOT EXISTS(SELECT 1 FROM transparent_targets WHERE node_id=nodes.id)`, cutoff); e != nil {
		dbError(w, e)
		return
	}
	var id int64
	var status string
	e = tx.QueryRowContext(r.Context(), "SELECT id,registration FROM nodes WHERE fingerprint=?", n.Fingerprint).Scan(&id, &status)
	now := time.Now().UTC().Format(time.RFC3339)
	addresses, _ := json.Marshal(n.Addresses)
	if errors.Is(e, sql.ErrNoRows) {
		var pending int
		if e = tx.QueryRowContext(r.Context(), "SELECT count(*) FROM nodes WHERE registration='pending'").Scan(&pending); e != nil {
			dbError(w, e)
			return
		}
		var fromSource int
		if e = tx.QueryRowContext(r.Context(), "SELECT count(*) FROM nodes WHERE registration='pending' AND enrollment_source=?", source).Scan(&fromSource); e != nil {
			dbError(w, e)
			return
		}
		if pending >= maxPending || fromSource >= maxPendingPerSource {
			fail(w, 429, "待审批节点过多")
			return
		}
		if !a.consumeNonce(n.Fingerprint, stamp) {
			fail(w, 401, "挑战已过期或使用")
			return
		}
		// Name claims are not identities: preserve a conflicting existing node.
		var exists int
		if e = tx.QueryRowContext(r.Context(), "SELECT count(*) FROM nodes WHERE name=?", n.Name).Scan(&exists); e != nil {
			dbError(w, e)
			return
		}
		if exists > 0 {
			rs := []rune(n.Name)
			if len(rs) > 47 {
				rs = rs[:47]
			}
			hash := sha256.Sum256(spki)
			n.Name = fmt.Sprintf("%s-%s", string(rs), hex.EncodeToString(hash[:6]))
		}
		result, err := tx.ExecContext(r.Context(), `INSERT INTO nodes(name,addresses,listen_port,protocol,fingerprint,registration,last_seen,version,reported_addresses,reported_listen_port,reported_protocol,enrollment_source)
    VALUES(?,?,?,?,?,'pending',?,?,?,?,?,?)`, n.Name, string(addresses), n.ListenPort, n.Protocol, n.Fingerprint, now, p.Version, string(addresses), n.ListenPort, n.Protocol, source)
		if err != nil {
			dbError(w, err)
			return
		}
		id, e = result.LastInsertId()
		status = "pending"
	} else if e == nil {
		if !a.consumeNonce(n.Fingerprint, stamp) {
			fail(w, 401, "挑战已过期或使用")
			return
		}
		if status == "manual" {
			status = "pending"
		}
		// The first enrollment supplies an initial endpoint. After that the
		// catalog is operator-owned; heartbeat updates must not silently
		// reinstate an explicitly removed address or listener.
		_, e = tx.ExecContext(r.Context(), `UPDATE nodes SET registration=?,last_seen=?,version=?,reported_addresses=?,reported_listen_port=?,reported_protocol=?,updated_at=? WHERE id=?`, status, now, p.Version, string(addresses), n.ListenPort, n.Protocol, now, id)
	}
	if e != nil {
		dbError(w, e)
		return
	}
	// Registration, heartbeat and effective configuration use one transaction.
	result := managedConfig{ID: id, Fingerprint: n.Fingerprint, Nonce: proof.Nonce, Status: status}
	if status == "approved" {
		self, err := scanNode(tx.QueryRowContext(r.Context(), nodeSelect+" WHERE id=?", id))
		if err != nil {
			dbError(w, err)
			return
		}
		result.Config, e = buildManagedConfig(r.Context(), tx, self)
		if e != nil {
			dbError(w, e)
			return
		}
	}
	result.Revision = configRevision(result.ID, result.Status, result.Config)
	if result.Revision == p.KnownRevision {
		result.Unchanged = true
		result.Config = ""
	}
	if e = tx.Commit(); e != nil {
		dbError(w, e)
		return
	}
	envelope, e := signConfig(a.controllerKey, result)
	if e != nil {
		dbError(w, e)
		return
	}
	respond(w, 200, envelope)
}

func (a *app) approval(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var request struct {
		Status      string `json:"status"`
		Fingerprint string `json:"fingerprint"`
	}
	if !decode(w, r, &request) {
		return
	}
	if (request.Status != "approved" && request.Status != "rejected") || !validDigest(request.Fingerprint) {
		fail(w, 400, "审批状态无效")
		return
	}
	ctx := r.Context()
	tx, e := a.db.BeginTx(ctx, nil)
	if e != nil {
		dbError(w, e)
		return
	}
	defer tx.Rollback()
	result, e := tx.ExecContext(ctx, "UPDATE nodes SET registration=?,updated_at=? WHERE id=? AND fingerprint=? AND registration<>'manual'", request.Status, time.Now().UTC().Format(time.RFC3339), id, request.Fingerprint)
	if e != nil {
		dbError(w, e)
		return
	}
	count, e := result.RowsAffected()
	if e != nil {
		dbError(w, e)
		return
	}
	if count == 0 {
		fail(w, 404, "未找到已注册节点")
		return
	}
	if e = allocateMissingVirtualIPs(ctx, tx); e != nil {
		dbError(w, e)
		return
	}
	n, e := scanNode(tx.QueryRowContext(ctx, nodeSelect+" WHERE n.id=?", id))
	if e != nil {
		dbError(w, e)
		return
	}
	if e = tx.Commit(); e != nil {
		dbError(w, e)
		return
	}
	respond(w, 200, n)
}
