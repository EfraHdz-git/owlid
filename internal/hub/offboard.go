package hub

import (
	"context"
	"net/http"
)

// Offboarding in one action: removing a person deletes their devices (the
// daemons then withdraw company tools and knowledge from their agents),
// sessions, passkeys, invites, the agents their gateways served, assistant connections, event subscriptions
// and personal tokens. Their past requests stay in the history.

// RemoveUser deletes a person and everything that lets them act.
func (s *Store) RemoveUser(ctx context.Context, userID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, q := range []string{
		`DELETE FROM agents WHERE device_id IN (SELECT id FROM devices WHERE user_id=?)`, // their gateways' agents
		`DELETE FROM devices WHERE user_id=?`, `DELETE FROM sessions WHERE user_id=?`, `DELETE FROM credentials WHERE user_id=?`,
		`DELETE FROM invites WHERE user_id=?`, `DELETE FROM device_codes WHERE user_id=?`, `DELETE FROM oauth_tokens WHERE user_id=?`,
		`DELETE FROM oauth_codes WHERE user_id=?`, `DELETE FROM event_subs WHERE user_id=?`, `DELETE FROM catalog_creds WHERE user_id=?`,
		`DELETE FROM mcp_codes WHERE user_id=?`, `DELETE FROM users WHERE id=?`,
	} {
		if _, err := tx.ExecContext(ctx, q, userID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Server) consoleRemovePerson(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	u, err := s.store.UserByName(r.Context(), r.PathValue("name"))
	if err != nil {
		fail(w, http.StatusNotFound, "no such person")
		return
	}
	if u.ID == admin.ID {
		fail(w, http.StatusBadRequest, "ask another admin to remove you")
		return
	}
	if u.Role == "admin" {
		us, _ := s.store.Users(r.Context())
		admins := 0
		for _, x := range us {
			if x.Role == "admin" {
				admins++
			}
		}
		if admins <= 1 {
			fail(w, http.StatusBadRequest, "the team needs at least one admin")
			return
		}
	}
	devices, _ := s.store.Devices(r.Context(), u.ID)
	if err := s.store.RemoveUser(r.Context(), u.ID); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, d := range devices {
		s.wake(d.ID) // end their long polls now
	}
	s.log.Info("person removed", "user", u.Name, "devices", len(devices), "by", admin.Name)
	writeJSON(w, map[string]any{"removed": u.Name, "devices": len(devices)})
}
