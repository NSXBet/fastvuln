package main

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"
)

func TestServiceFiles(t *testing.T) {
	p := serviceParams{Bin: "/opt/fastvuln", CacheDir: "/var/cache/fv", Home: "/home/u", Interval: "10min", Jitter: "2min", IntervalSeconds: 600}
	linux, err := serviceFor("linux", p)
	if err != nil {
		t.Fatal(err)
	}
	svc := linux.files["/home/u/.config/systemd/user/fastvuln-sync.service"]
	timer := linux.files["/home/u/.config/systemd/user/fastvuln-sync.timer"]
	for _, want := range []string{"ExecStart=/opt/fastvuln sync --min-interval 0 --trigger timer", "Environment=FASTVULN_CACHE_DIR=/var/cache/fv"} {
		if !strings.Contains(svc, want) {
			t.Errorf("service lacks %q:\n%s", want, svc)
		}
	}
	if strings.Contains(svc, "FASTVULN_OCI_REPO") {
		t.Errorf("service sets an empty stream:\n%s", svc)
	}
	if !strings.Contains(timer, "OnUnitActiveSec=10min") || !strings.Contains(timer, "RandomizedDelaySec=2min") {
		t.Errorf("timer:\n%s", timer)
	}

	mac, err := serviceFor("darwin", p)
	if err != nil {
		t.Fatal(err)
	}
	plist := mac.files["/home/u/Library/LaunchAgents/dev.fastvuln.sync.plist"]
	if !strings.Contains(plist, "<integer>600</integer>") || !strings.Contains(plist, "<string>/opt/fastvuln</string><string>sync</string>") {
		t.Errorf("plist:\n%s", plist)
	}
	if _, err := serviceFor("windows", p); err == nil {
		t.Error("windows: want an error naming the scheduler command")
	}
	if systemdSpan(90e9) != "90s" {
		t.Error(systemdSpan(90e9))
	}
}

// The plist is well-formed XML with the cache dir set.
func TestServicePlistParses(t *testing.T) {
	mac, err := serviceFor("darwin", serviceParams{Bin: "/b", CacheDir: "/c", OCI: "r/x:current", Home: "/h", IntervalSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	dec := xml.NewDecoder(strings.NewReader(mac.files["/h/Library/LaunchAgents/dev.fastvuln.sync.plist"]))
	dec.Strict = true
	for {
		_, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestServicePrintJSON(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("no background service on this system")
	}
	var out, errOut bytes.Buffer
	if code := service([]string{"print", "--json", "--interval", "30m"}, &out, &errOut); code != 0 {
		t.Fatalf("print --json = %d: %s", code, errOut.String())
	}
	var got serviceResult
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out.String())
	}
	if got.Action != "print" || got.IntervalSeconds != 1800 || len(got.Files) == 0 || len(got.Contents) != len(got.Files) {
		t.Errorf("print --json = %+v", got)
	}
}

func TestServicePrintPreservesSourceOptOut(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("no background service on this system")
	}
	t.Setenv("FASTVULN_SOURCES", "osv")
	var out, errOut bytes.Buffer
	if code := service([]string{"print"}, &out, &errOut); code != 0 {
		t.Fatalf("print exit %d: %s", code, &errOut)
	}
	want := "Environment=FASTVULN_SOURCES=osv"
	if runtime.GOOS == "darwin" {
		want = "<key>FASTVULN_SOURCES</key><string>osv</string>"
	}
	if !strings.Contains(out.String(), want) {
		t.Fatalf("printed scheduler does not preserve opt-out: %s", &out)
	}
}
