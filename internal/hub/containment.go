package hub

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Containment (phase 7): kill switches. An admin (or the security group)
// can stop every agent on one machine, or on every machine (an incident).
// Devices learn it on their next long poll (within seconds: the hub wakes
// them) and deny every agent action until it is lifted. A stop needs no
// signature: the worst a compromised hub can do with it is stop work, and a
// resume only returns to normal policy, it never grants anything. Each
// resume also clears the device's own circuit-breaker pauses.

const containmentSchema = `CREATE TABLE IF NOT EXISTS device_controls (device_id TEXT PRIMARY KEY, reason TEXT NOT NULL DEFAULT '',
  by_name TEXT NOT NULL DEFAULT '', at INTEGER NOT NULL DEFAULT 0, stopped INTEGER NOT NULL DEFAULT 0, epoch INTEGER NOT NULL DEFAULT 0);`

// Stop is an active kill switch.
type Stop struct {
	Reason string    `json:"reason"`
	By     string    `json:"by"`
	At     time.Time `json:"at"`
}

// Controls is what a device must enforce beyond its policy.
type Controls struct {
	StopAll *Stop `json:"stop_all,omitempty"` // every machine
	Device  *Stop `json:"device,omitempty"`   // this machine
	// Epoch grows with every resume (this machine's or everyone's): a
	// device seeing it grow clears its own circuit-breaker pauses.
	Epoch int64 `json:"epoch"`
}

func (s *Store) stopAll(ctx context.Context) *Stop {
	var st Stop
	if v := s.setting(ctx, "stop_all"); v != "" && json.Unmarshal([]byte(v), &st) == nil {
		return &st
	}
	return nil
}

func (s *Store) globalEpoch(ctx context.Context) int64 {
	n, _ := strconv.ParseInt(s.setting(ctx, "resume_epoch"), 10, 64)
	return n
}

// controls is what one device must enforce now.
func (s *Store) controls(ctx context.Context, deviceID string) Controls {
	c := Controls{StopAll: s.stopAll(ctx), Epoch: s.globalEpoch(ctx)}
	var st Stop
	var at, epoch int64
	var stopped bool
	if s.db.QueryRowContext(ctx, `SELECT reason, by_name, at, stopped, epoch FROM device_controls WHERE device_id=?`, deviceID).
		Scan(&st.Reason, &st.By, &at, &stopped, &epoch) == nil {
		c.Epoch += epoch
		if stopped {
			st.At = time.Unix(at, 0)
			c.Device = &st
		}
	}
	return c
}

func (s *Store) setDeviceStop(ctx context.Context, deviceID string, stop bool, reason, by string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO device_controls (device_id,reason,by_name,at,stopped,epoch) VALUES (?,?,?,?,?,0)
		ON CONFLICT(device_id) DO UPDATE SET reason=excluded.reason, by_name=excluded.by_name, at=excluded.at, stopped=excluded.stopped,
		epoch=device_controls.epoch + (CASE WHEN excluded.stopped=0 THEN 1 ELSE 0 END)`, deviceID, reason, by, s.now().Unix(), stop)
	return err
}

func (s *Server) canContain(w http.ResponseWriter, r *http.Request) (*User, bool) {
	u, ok := s.requireUser(w, r)
	if !ok {
		return nil, false
	}
	if u.Role != "admin" && !slices.Contains(u.Groups, "security") {
		fail(w, http.StatusForbidden, "only admins and the security group can stop agents")
		return nil, false
	}
	return u, true
}

// consoleContainment reports the active kill switches.
func (s *Server) consoleContainment(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireUser(w, r); !ok {
		return
	}
	type stopped struct {
		DeviceID string `json:"device_id"`
		Device   string `json:"device"`
		Stop
	}
	out := struct {
		StopAll *Stop     `json:"stop_all"`
		Devices []stopped `json:"devices"`
	}{StopAll: s.store.stopAll(r.Context()), Devices: []stopped{}}
	_, devices := s.nameMaps(r.Context())
	rows, err := s.store.db.QueryContext(r.Context(), `SELECT device_id, reason, by_name, at FROM device_controls WHERE stopped=1`)
	if err == nil {
		for rows.Next() {
			var x stopped
			var at int64
			if rows.Scan(&x.DeviceID, &x.Reason, &x.By, &at) == nil {
				x.At, x.Device = time.Unix(at, 0), devices[x.DeviceID]
				out.Devices = append(out.Devices, x)
			}
		}
		_ = rows.Close()
	}
	writeJSON(w, out)
}

// consoleStopDevice stops (or resumes) every agent on one device.
func (s *Server) consoleStopDevice(w http.ResponseWriter, r *http.Request) {
	u, ok := s.canContain(w, r)
	if !ok {
		return
	}
	stop := strings.HasSuffix(r.URL.Path, "/stop")
	var in struct {
		Reason string `json:"reason"`
	}
	_ = decode(r, &in)
	id := r.PathValue("id")
	ds, _ := s.store.Devices(r.Context(), "")
	i := slices.IndexFunc(ds, func(d Device) bool { return d.ID == id })
	if i < 0 {
		fail(w, http.StatusNotFound, "no such device")
		return
	}
	if stop && strings.TrimSpace(in.Reason) == "" {
		fail(w, http.StatusBadRequest, "say why (the developer sees it)")
		return
	}
	if err := s.store.setDeviceStop(r.Context(), id, stop, truncate(strings.TrimSpace(in.Reason), 300), u.Name); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.wake(id)
	s.containmentChanged(r.Context(), u, stop, ds[i].Name, in.Reason, ds[i].UserID)
	writeJSON(w, s.store.controls(r.Context(), id))
}

// consoleStopAll stops (or resumes) every agent on every machine.
func (s *Server) consoleStopAll(w http.ResponseWriter, r *http.Request) {
	u, ok := s.canContain(w, r)
	if !ok {
		return
	}
	stop := strings.HasSuffix(r.URL.Path, "/stop-all")
	var in struct {
		Reason string `json:"reason"`
	}
	_ = decode(r, &in)
	if stop {
		if strings.TrimSpace(in.Reason) == "" {
			fail(w, http.StatusBadRequest, "say why (every developer sees it)")
			return
		}
		v, _ := json.Marshal(Stop{Reason: truncate(strings.TrimSpace(in.Reason), 300), By: u.Name, At: s.store.now().UTC()})
		_ = s.store.setSetting(r.Context(), "stop_all", string(v))
	} else {
		_ = s.store.setSetting(r.Context(), "stop_all", "")
		_ = s.store.setSetting(r.Context(), "resume_epoch", strconv.FormatInt(s.store.globalEpoch(r.Context())+1, 10))
	}
	ds, _ := s.store.Devices(r.Context(), "")
	for _, d := range ds {
		s.wake(d.ID)
	}
	s.containmentChanged(r.Context(), u, stop, "", in.Reason, "")
	writeJSON(w, map[string]any{"stop_all": s.store.stopAll(r.Context())})
}

// containmentChanged logs a kill switch and tells the people affected.
func (s *Server) containmentChanged(ctx context.Context, by *User, stop bool, device, reason, ownerID string) {
	what := map[bool]string{true: "stopped", false: "resumed"}[stop]
	where := "every machine"
	if device != "" {
		where = device
	}
	s.log.Warn("agents "+what, "where", where, "by", by.Name, "reason", reason)
	s.otelLog(ctx, "owlid.containment", map[bool]string{true: "critical", false: "low"}[stop], "Agents "+what+" on "+where+" by "+by.Name,
		map[string]any{"owlid.containment": what, "owlid.where": where, "owlid.by": by.Name, "owlid.reason": reason})
	s.chatContainment(ctx, by.Display, what, where, reason)
	users, _ := s.store.Users(ctx)
	ns := s.store.Notifications(ctx)
	text := "Owlid: agents " + what + " on " + where + " by " + by.Name + "."
	if stop {
		text += " Reason: " + reason + ". Every agent action there is denied until it is resumed."
	}
	for _, u := range users {
		if u.ID != by.ID && (ownerID == "" || u.ID == ownerID || u.Role == "admin") {
			go s.tellPerson(context.WithoutCancel(ctx), ns, u, "Owlid: agents "+what, text, "containment")
		}
	}
}

// Tag fingerprints the controls, so a device can say which ones it last saw.
func (c Controls) Tag() string {
	data, _ := json.Marshal(c)
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:8])
}
