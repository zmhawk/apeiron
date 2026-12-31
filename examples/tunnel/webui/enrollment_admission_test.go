package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestStatelessEnrollmentAdmission(t *testing.T) {
	db, err := openDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	key, err := managedIdentity(db)
	if err != nil {
		t.Fatal(err)
	}
	app := &app{db: db, controllerKey: key}
	h := app.handler("100.64.90.10:19092")
	a, b, operator := "100.70.1.2:1234", "100.70.1.3:1234", "100.64.90.10:1234"
	call := func(method, path, source string, body any, want int) []byte {
		t.Helper()
		data, _ := json.Marshal(body)
		r := httptest.NewRequest(method, "https://100.64.90.10:19092"+path, bytes.NewReader(data))
		r.RemoteAddr = source
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s: got %d want %d: %s", path, w.Code, want, w.Body.String())
		}
		return w.Body.Bytes()
	}
	challenge := func(source string) string {
		var c challengeResponse
		json.Unmarshal(call("POST", "/api/enrollment/challenge", source, struct{}{}, 200), &c)
		return c.Nonce
	}
	newKey := func() (*mldsa.PrivateKey, []byte) {
		k, e := mldsa.GenerateKey(mldsa.MLDSA87())
		if e != nil {
			t.Fatal(e)
		}
		spki, e := x509.MarshalPKIXPublicKey(k.Public())
		if e != nil {
			t.Fatal(e)
		}
		return k, spki
	}
	proof := func(ticket, name string, k *mldsa.PrivateKey, spki []byte) enrollmentProof {
		nonce, _ := raw64.DecodeString(ticket)
		payload, _ := json.Marshal(enrollmentPayload{Name: name, Addresses: []string{"192.0.2.1"}, ListenPort: 41000, Protocol: "h2"})
		sig, e := k.Sign(nil, append(append([]byte(pollDomain), nonce...), payload...), nil)
		if e != nil {
			t.Fatal(e)
		}
		return enrollmentProof{ticket, raw64.EncodeToString(spki), raw64.EncodeToString(payload), raw64.EncodeToString(sig)}
	}
	poll := func(source string, p enrollmentProof, want int) { call("POST", "/api/config/poll", source, p, want) }
	good, spki := newKey()
	fp := fingerprintOf(spki)
	// Anonymous issuance cannot reserve slots or starve a legitimate poll.
	for i := 0; i < 512; i++ {
		challenge(a)
	}
	if len(app.replayed) != 0 {
		t.Fatal("anonymous challenges allocated replay state")
	}
	p := proof(challenge(b), "legitimate", good, spki)
	poll(a, p, 401) // wrong socket source
	poll(b, p, 200)
	poll(b, p, 401) // exact replay
	call("PUT", "/api/nodes/1/approval", operator, map[string]string{"status": "approved", "fingerprint": fp}, 200)
	old := proof(challenge(b), "legitimate", good, spki)
	fresh := proof(challenge(b), "legitimate", good, spki)
	poll(b, fresh, 200)
	poll(b, old, 401) // older valid proof cannot roll back metadata
	for i := 0; i < maxPendingPerSource+1; i++ {
		k, s := newKey()
		want := 200
		if i == maxPendingPerSource {
			want = 429
		}
		poll(a, proof(challenge(a), fmt.Sprintf("pending-%d", i), k, s), want)
	}
	k, s := newKey()
	poll(b, proof(challenge(b), "other-source", k, s), 200)
	// Seed global quota in this isolated fixture. Approved identity remains operable.
	for i := maxPendingPerSource + 1; i < maxPending; i++ {
		if _, e := db.Exec("INSERT INTO nodes(name,addresses,listen_port,protocol,fingerprint,registration,enrollment_source) VALUES(?,'[]',41000,'h2',?,'pending','100.70.1.5')", fmt.Sprintf("fixture-%d", i), fmt.Sprintf("fixture-fp-%d", i)); e != nil {
			t.Fatal(e)
		}
	}
	poll(b, proof(challenge(b), "legitimate", good, spki), 200)
	k2, s2 := newKey()
	poll(b, proof(challenge(b), "new-when-full", k2, s2), 429)
	// Expiration is based on creation, not refreshed by an endless heartbeat.
	if _, e := db.Exec("UPDATE nodes SET created_at=?,last_seen=? WHERE registration='pending'", time.Now().UTC().Add(-pendingTTL-time.Hour).Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339)); e != nil {
		t.Fatal(e)
	}
	poll(b, proof(challenge(b), "new-after-expiry", k2, s2), 200)
	var count int
	if e := db.QueryRow("SELECT count(*) FROM nodes WHERE registration='pending'").Scan(&count); e != nil || count != 1 {
		t.Fatalf("pending=%d err=%v", count, e)
	}
	// An outdated admin row cannot approve a replacement that reused its ID.
	call("PUT", "/api/nodes/2/approval", operator, map[string]string{"status": "approved", "fingerprint": fingerprintOf(s)}, 404)
	var status string
	if e := db.QueryRow("SELECT registration FROM nodes WHERE fingerprint=?", fingerprintOf(s2)).Scan(&status); e != nil || status != "pending" {
		t.Fatal(status, e)
	}
	// Tamper/expiration checks don't consume identity replay state.
	expired := challenge(b)
	raw, _ := raw64.DecodeString(expired)
	raw[15] ^= 1
	poll(b, proof(raw64.EncodeToString(raw), "legitimate", good, spki), 401)
	app.enrollMu.Lock()
	app.challengeEpoch = app.challengeEpoch.Add(-nonceTTL - time.Second)
	app.enrollMu.Unlock()
	poll(b, proof(expired, "legitimate", good, spki), 401)
}
