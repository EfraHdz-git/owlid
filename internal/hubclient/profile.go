package hubclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/EfraHdz-git/owlid/internal/hub"
)

// Team profile files in the state directory (see policy.TeamProfilePath).
const (
	TeamProfileFile = "team-profile.yaml"
	TeamProfileRole = "team-profile.role"
)

// SyncProfile fetches the company profile for this device owner's role and
// writes it only if an admin of the pinned roster signed exactly those
// bytes, for this hub and this role, and it merges with the built-in pack.
// With none published, the built-in profile applies again. It reports
// whether the files changed.
func (c *Client) SyncProfile(ctx context.Context, dir string) (bool, error) {
	if c.getTrust() == nil {
		return false, errors.New("no pinned roster")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.link.URL+"/device/v1/profile", nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+c.link.Token)
	res, err := c.http.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = res.Body.Close() }()
	yamlPath, rolePath := filepath.Join(dir, TeamProfileFile), filepath.Join(dir, TeamProfileRole)
	switch res.StatusCode {
	case http.StatusNoContent: // the built-in profile for this role
		_, statErr := os.Stat(yamlPath)
		_ = os.Remove(yamlPath)
		_ = os.Remove(rolePath)
		return statErr == nil, nil
	case http.StatusOK:
	default:
		return false, fmt.Errorf("hub: %s", res.Status)
	}
	var p hub.TeamProfile
	if err := json.NewDecoder(res.Body).Decode(&p); err != nil {
		return false, err
	}
	if err := c.getTrust().VerifyProfile(p.Signed, p.Signer, p.Assertion); err != nil {
		return false, fmt.Errorf("company profile refused: %w", err)
	}
	var f hub.SignedProfileForm
	if err := json.Unmarshal(p.Signed, &f); err != nil || f.V != "owlid-profile/v1" {
		return false, errors.New("company profile refused: unreadable signed form")
	}
	if strings.TrimRight(f.Hub, "/") != c.getTrust().Origin() || f.Role != c.getTrust().Role(c.link.User) {
		return false, errors.New("company profile refused: signed for another hub or role")
	}
	if err := hub.ValidateProfile(f.Role, f.YAML); err != nil {
		return false, fmt.Errorf("company profile refused: %w", err)
	}
	if cur, err := os.ReadFile(yamlPath); err == nil && bytes.Equal(cur, []byte(f.YAML)) {
		return false, nil
	}
	if err := writeAtomic(yamlPath, []byte(f.YAML)); err != nil {
		return false, err
	}
	return true, writeAtomic(rolePath, []byte(f.Role+"\n"))
}

func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	_ = tmp.Close()
	return os.Rename(tmp.Name(), path)
}

// WatchProfile keeps the company profile current (every minute).
func (c *Client) WatchProfile(ctx context.Context, log *slog.Logger, dir string) {
	for {
		changed, err := c.SyncProfile(ctx, dir)
		switch {
		case err != nil:
			log.Warn("company profile", "err", err)
		case changed:
			log.Info("company profile updated", "role", c.getTrust().Role(c.link.User))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}
