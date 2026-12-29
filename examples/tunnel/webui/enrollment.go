package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const pollDomain = "apeiron-poll-v3\x00"
const nonceTTL = 2 * time.Minute
const maxNonces = 256
const maxPending = 128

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

func (a *app) enrollmentChallenge(w http.ResponseWriter, r *http.Request) {
	var request struct{}
	if !decode(w, r, &request) {
		return
	}
	now := time.Now()
	a.enrollMu.Lock()
	defer a.enrollMu.Unlock()
	if a.nonces == nil {
		a.nonces = make(map[string]time.Time)
	}
	for n, expires := range a.nonces {
		if !expires.After(now) {
			delete(a.nonces, n)
		}
	}
	if len(a.nonces) >= maxNonces {
		fail(w, 429, "注册请求过多，请稍后重试")
		return
	}
	var n [32]byte
	if _, e := rand.Read(n[:]); e != nil {
		fail(w, 500, "无法生成挑战")
		return
	}
	encoded := raw64.EncodeToString(n[:])
	a.nonces[encoded] = now.Add(nonceTTL)
	respond(w, 200, challengeResponse{encoded, int(nonceTTL / time.Second)})
}
func (a *app) consumeNonce(nonce string) bool {
	a.enrollMu.Lock()
	defer a.enrollMu.Unlock()
	expires, ok := a.nonces[nonce]
	delete(a.nonces, nonce)
	return ok && expires.After(time.Now())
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
	if !a.consumeNonce(proof.Nonce) {
		fail(w, 401, "挑战已过期或使用")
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
		if pending >= maxPending {
			fail(w, 429, "待审批节点过多")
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
		result, err := tx.ExecContext(r.Context(), `INSERT INTO nodes(name,addresses,listen_port,protocol,fingerprint,registration,last_seen,version,reported_addresses,reported_listen_port,reported_protocol)
    VALUES(?,?,?,?,?,'pending',?,?,?,?,?)`, n.Name, string(addresses), n.ListenPort, n.Protocol, n.Fingerprint, now, p.Version, string(addresses), n.ListenPort, n.Protocol)
		if err != nil {
			dbError(w, err)
			return
		}
		id, e = result.LastInsertId()
		status = "pending"
	} else if e == nil {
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
		Status string `json:"status"`
	}
	if !decode(w, r, &request) {
		return
	}
	if request.Status != "approved" && request.Status != "rejected" {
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
	result, e := tx.ExecContext(ctx, "UPDATE nodes SET registration=?,updated_at=? WHERE id=? AND registration<>'manual'", request.Status, time.Now().UTC().Format(time.RFC3339), id)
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
