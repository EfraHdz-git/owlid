package hub

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/EfraHdz-git/owlid/internal/posture"
)

// Posture (phase 7): every daemon reports, every few minutes and without
// content, which agents are installed and hooked, whether managed settings
// lock the hook, the gateway, profile and version, and any session that
// used tools without Owlid seeing it. Drift becomes a finding, raised once
// while it lasts; an agent hooked again closes its finding.

const postureSchema = `CREATE TABLE IF NOT EXISTS device_posture (device_id TEXT PRIMARY KEY, data TEXT NOT NULL, at INTEGER NOT NULL);`

// DevicePosture is a device's latest report.
type DevicePosture struct {
	posture.Report
	At time.Time `json:"at"`
}

func (s *Store) posture(ctx context.Context, deviceID string) *DevicePosture {
	var data string
	var at int64
	if s.db.QueryRowContext(ctx, `SELECT data, at FROM device_posture WHERE device_id=?`, deviceID).Scan(&data, &at) != nil {
		return nil
	}
	var p DevicePosture
	if json.Unmarshal([]byte(data), &p.Report) != nil {
		return nil
	}
	p.At = time.Unix(at, 0)
	return &p
}

// openFinding is the id of the open finding with this key, or "".
func (s *Store) openFinding(ctx context.Context, key string) string {
	var id string
	if err := s.db.QueryRowContext(ctx, `SELECT id FROM findings WHERE fingerprint=? AND status='open'`, key).Scan(&id); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return ""
	}
	return id
}

// raiseOnce adds a finding unless one with the same key is still open.
func (s *Server) raiseOnce(ctx context.Context, key string, f StoredFinding) (StoredFinding, bool) {
	if s.store.openFinding(ctx, key) != "" {
		return f, false
	}
	f.ID = fmt.Sprintf("%s-%d", strings.ReplaceAll(key, ":", "-"), s.store.now().Unix())
	ok, err := s.store.addFinding(ctx, f, key)
	return f, err == nil && ok
}

var agentLabel = map[string]string{"claude-code": "Claude Code", "codex": "Codex", "cursor": "Cursor", "antigravity": "Antigravity", "copilot": "GitHub Copilot"}

// devicePosture is POST /device/v1/posture.
func (s *Server) devicePosture(w http.ResponseWriter, r *http.Request) {
	d := deviceOf(r)
	var rep posture.Report
	if decode(r, &rep) != nil || len(rep.Agents) > 10 || len(rep.Unsupervised) > 50 || len(rep.MCPServers) > 200 {
		fail(w, http.StatusBadRequest, "a posture report is required")
		return
	}
	ctx := r.Context()
	data, _ := json.Marshal(rep)
	if _, err := s.store.db.ExecContext(ctx, `INSERT INTO device_posture (device_id,data,at) VALUES (?,?,?)
		ON CONFLICT(device_id) DO UPDATE SET data=excluded.data, at=excluded.at`, d.ID, string(data), s.store.now().Unix()); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.recordMCPServers(ctx, d.ID, rep.MCPServers)
	var fresh []StoredFinding
	base := StoredFinding{DeviceID: d.ID, OwnerID: d.UserID, Status: "open", Created: s.store.now()}
	for _, a := range rep.Agents {
		key := "unhooked:" + d.ID + ":" + a.Name
		if !a.Installed || a.Hooked {
			if id := s.store.openFinding(ctx, key); id != "" {
				_ = s.store.ResolveFinding(ctx, id, "posture") // hooked again (or removed)
			}
			continue
		}
		f := base
		f.Kind, f.Severity = "unhooked_agent", "high"
		f.Summary = fmt.Sprintf("%s is installed on %s but Owlid's hook is missing: its agent runs unsupervised (%s).", agentLabel[a.Name], d.Name, a.Detail)
		f.Data, _ = json.Marshal(map[string]any{"agent": a.Name, "evidence": []map[string]any{{"tool": a.Name, "action": a.Detail, "outcome": "hook missing"}}})
		if f, ok := s.raiseOnce(ctx, key, f); ok {
			fresh = append(fresh, f)
		}
	}
	for _, u := range rep.Unsupervised {
		f := base
		f.Kind, f.Severity = "unsupervised_session", "high"
		f.Summary = fmt.Sprintf("A %s session on %s used tools with no Owlid decision: the hook was removed or bypassed (project %s).", agentLabel[u.Agent], d.Name, u.Project)
		f.Data, _ = json.Marshal(map[string]any{"agent": u.Agent, "session_id": u.ID, "project": u.Project,
			"evidence": []map[string]any{{"time": u.LastTool, "tool": u.Agent, "action": "session " + u.ID, "outcome": "tools used, no Owlid decision"}}})
		if f, ok := s.raiseOnce(ctx, "unsupervised:"+d.ID+":"+u.ID, f); ok {
			fresh = append(fresh, f)
		}
	}
	if len(fresh) > 0 {
		s.log.Warn("posture findings", "device", d.Name, "new", len(fresh))
		go s.announceFindings(context.WithoutCancel(ctx), fresh)
	}
	writeJSON(w, map[string]int{"new_findings": len(fresh)})
}
