package hub

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/EfraHdz-git/owlid/internal/audit"
)

// Audit escrow: each device uploads its audit chain's heads (sequence,
// hashes, signatures; never the content). The hub verifies every signature
// with the device's audit key and refuses gaps or a rewritten history, so a
// device's log can later be proven complete and unedited up to the last
// report, and a device that stops reporting is visible.

const auditSchema = `
CREATE TABLE IF NOT EXISTS audit_heads (device_id TEXT NOT NULL, seq INTEGER NOT NULL, time TEXT NOT NULL,
  prev_hash TEXT NOT NULL, hash TEXT NOT NULL, sig TEXT NOT NULL, PRIMARY KEY (device_id, seq));
CREATE UNIQUE INDEX IF NOT EXISTS audit_heads_hash ON audit_heads(device_id, hash);
`

// AuditState is how far a device's audit chain has been verified.
type AuditState struct {
	Seq      int64     `json:"seq"`
	Hash     string    `json:"hash"`
	Reported time.Time `json:"reported"`
	// Key is the device's audit public key (hex), to check its exports:
	// owlid audit verify-export FILE -key KEY.
	Key string `json:"key,omitempty"`
}

func (s *Store) auditKey(ctx context.Context, deviceID string) (ed25519.PublicKey, error) {
	var k string
	if err := s.db.QueryRowContext(ctx, `SELECT audit_key FROM devices WHERE id=?`, deviceID).Scan(&k); err != nil {
		return nil, err
	}
	if k == "" {
		return nil, nil
	}
	b, err := base64.StdEncoding.DecodeString(k)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("stored audit key is damaged")
	}
	return b, nil
}

// SetAuditKey registers a device's audit key once (first write wins: a
// stolen device token cannot swap it later).
func (s *Store) SetAuditKey(ctx context.Context, deviceID string, key ed25519.PublicKey) error {
	cur, err := s.auditKey(ctx, deviceID)
	if err != nil {
		return err
	}
	enc := base64.StdEncoding.EncodeToString(key)
	if cur != nil {
		if base64.StdEncoding.EncodeToString(cur) != enc {
			return errors.New("this device already registered a different audit key")
		}
		return nil
	}
	_, err = s.db.ExecContext(ctx, `UPDATE devices SET audit_key=? WHERE id=?`, enc, deviceID)
	return err
}

// AuditHead is the last verified entry of a device's chain.
func (s *Store) AuditHead(ctx context.Context, deviceID string) (AuditState, error) {
	var st AuditState
	var reported int64
	err := s.db.QueryRowContext(ctx, `SELECT seq, hash, audit_reported FROM audit_heads JOIN devices ON devices.id=audit_heads.device_id
		WHERE device_id=? ORDER BY seq DESC LIMIT 1`, deviceID).Scan(&st.Seq, &st.Hash, &reported)
	if k, kerr := s.auditKey(ctx, deviceID); kerr == nil && k != nil {
		st.Key = hex.EncodeToString(k)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return AuditState{Key: st.Key}, nil
	}
	if reported > 0 {
		st.Reported = time.Unix(reported, 0)
	}
	return st, err
}

// AppendAudit verifies and stores a batch of heads that must continue the
// device's chain exactly.
func (s *Store) AppendAudit(ctx context.Context, deviceID string, heads []audit.Head) (AuditState, error) {
	key, err := s.auditKey(ctx, deviceID)
	if err != nil {
		return AuditState{}, err
	}
	if key == nil {
		return AuditState{}, errors.New("register the device's audit key first")
	}
	cur, err := s.AuditHead(ctx, deviceID)
	if err != nil {
		return AuditState{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AuditState{}, err
	}
	defer func() { _ = tx.Rollback() }()
	for _, h := range heads {
		// The first report may start anywhere (a log older than the link);
		// after that the chain must continue exactly.
		if cur.Seq > 0 && (h.Seq != cur.Seq+1 || h.PrevHash != cur.Hash) {
			return cur, fmt.Errorf("entry %d does not continue the verified chain at %d", h.Seq, cur.Seq)
		}
		hash, err1 := hex.DecodeString(h.Hash)
		sig, err2 := hex.DecodeString(h.Sig)
		if err1 != nil || err2 != nil || !ed25519.Verify(key, hash, sig) {
			return cur, fmt.Errorf("entry %d: bad signature", h.Seq)
		}
		// Each hash commits to its predecessor, so a device never signs the
		// same hash twice: a repeat is an old entry replayed under a new
		// sequence number (the hub cannot recompute hashes without content).
		var seen int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_heads WHERE device_id=? AND hash=?`, deviceID, h.Hash).Scan(&seen); err != nil {
			return cur, err
		}
		if seen > 0 || h.Hash == h.PrevHash {
			return cur, fmt.Errorf("entry %d replays an already reported entry", h.Seq)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO audit_heads (device_id,seq,time,prev_hash,hash,sig) VALUES (?,?,?,?,?,?)`,
			deviceID, h.Seq, h.Time, h.PrevHash, h.Hash, h.Sig); err != nil {
			return cur, err
		}
		cur = AuditState{Seq: h.Seq, Hash: h.Hash}
	}
	now := s.now()
	if _, err := tx.ExecContext(ctx, `UPDATE devices SET audit_reported=? WHERE id=?`, now.Unix(), deviceID); err != nil {
		return cur, err
	}
	cur.Reported = now
	return cur, tx.Commit()
}

// --- HTTP (device token) ---

func (s *Server) deviceAuditKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Key string `json:"key"`
	}
	if decode(r, &body) != nil {
		fail(w, http.StatusBadRequest, "key is required")
		return
	}
	k, err := base64.StdEncoding.DecodeString(body.Key)
	if err != nil || len(k) != ed25519.PublicKeySize {
		fail(w, http.StatusBadRequest, "key must be a base64 Ed25519 public key")
		return
	}
	if err := s.store.SetAuditKey(r.Context(), deviceOf(r).ID, k); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) deviceAuditHead(w http.ResponseWriter, r *http.Request) {
	st, err := s.store.AuditHead(r.Context(), deviceOf(r).ID)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, st)
}

func (s *Server) deviceAuditAppend(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Heads []audit.Head `json:"heads"`
	}
	// 500 heads are about 200 KB (hashes and signatures), over the default
	// body limit: a device linked with a long local history must still report it.
	if decodeMax(r, &body, 512<<10) != nil || len(body.Heads) == 0 || len(body.Heads) > 500 {
		fail(w, http.StatusBadRequest, "1 to 500 heads are required")
		return
	}
	st, err := s.store.AppendAudit(r.Context(), deviceOf(r).ID, body.Heads)
	if err != nil {
		s.log.Warn("audit upload refused", "device", deviceOf(r).ID, "verified_to", st.Seq, "err", err)
		fail(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, st)
}
