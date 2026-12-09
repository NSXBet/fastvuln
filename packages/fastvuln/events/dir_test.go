package events

import (
	"errors"
	"path/filepath"
	"testing"
)

// The log is in the user's state directory on each OS, never the cache;
// FASTVULN_LOG_DIR wins everywhere.
func TestDirFor(t *testing.T) {
	home := func() (string, error) { return "/home/u", nil }
	noHome := func() (string, error) { return "", errors.New("no home") }
	cases := []struct {
		goos string
		env  map[string]string
		home func() (string, error)
		want string // "" for an error
	}{
		{"linux", nil, home, filepath.Join("/home/u", ".local", "state", "fastvuln", "logs")},
		{"linux", map[string]string{"XDG_STATE_HOME": "/state"}, home, filepath.Join("/state", "fastvuln", "logs")},
		{"linux", map[string]string{"XDG_STATE_HOME": "rel"}, home, filepath.Join("/home/u", ".local", "state", "fastvuln", "logs")},
		{"freebsd", nil, home, filepath.Join("/home/u", ".local", "state", "fastvuln", "logs")},
		{"darwin", map[string]string{"XDG_STATE_HOME": "/state"}, home, filepath.Join("/home/u", "Library", "Logs", "fastvuln")},
		{"windows", map[string]string{"LOCALAPPDATA": `C:\Users\u\AppData\Local`}, home, filepath.Join(`C:\Users\u\AppData\Local`, "fastvuln", "logs")},
		{"windows", nil, home, ""},
		{"linux", nil, noHome, ""},
		{"linux", map[string]string{"FASTVULN_LOG_DIR": "/elsewhere"}, noHome, "/elsewhere"},
		{"windows", map[string]string{"FASTVULN_LOG_DIR": "/elsewhere"}, noHome, "/elsewhere"},
	}
	for _, c := range cases {
		got, err := dirFor(c.goos, func(k string) string { return c.env[k] }, c.home)
		if got != c.want || (err != nil) != (c.want == "") {
			t.Errorf("%s %v: %q, %v; want %q", c.goos, c.env, got, err, c.want)
		}
	}
}
