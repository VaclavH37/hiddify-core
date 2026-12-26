package db

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/syndtr/goleveldb/leveldb"
)

type healRow struct {
	Id    string
	Value string
}

// inTempDir runs the test in an empty directory: getDB opens ./data/<name>.db.
func inTempDir(t *testing.T) string {
	t.Helper()
	t.Chdir(t.TempDir())
	if err := os.Mkdir("data", 0o755); err != nil {
		t.Fatal(err)
	}
	return filepath.Join("data", "healRow.db")
}

func save(t *testing.T, value string) {
	t.Helper()
	if err := GetTable[healRow]().UpdateInsert(&healRow{Id: "settings", Value: value}); err != nil {
		t.Fatal(err)
	}
}

func files(t *testing.T, pattern string) []string {
	t.Helper()
	found, err := filepath.Glob(pattern)
	if err != nil || len(found) == 0 {
		t.Fatalf("no %s to damage (%v)", pattern, err)
	}
	return found
}

// What an unclean shutdown left on an Android emulator: every file in place,
// and a MANIFEST of 0 bytes. The settings are still in the table files.
func TestAnEmptyManifestIsRepaired(t *testing.T) {
	path := inTempDir(t)
	save(t, "first")
	save(t, "kept")
	for _, manifest := range files(t, filepath.Join(path, "MANIFEST-*")) {
		if err := os.Truncate(manifest, 0); err != nil {
			t.Fatal(err)
		}
	}

	began := time.Now()
	row, err := GetTable[healRow]().Get("settings")
	if err != nil {
		t.Fatalf("the settings are lost: %v", err)
	}
	if row.Value != "kept" {
		t.Errorf("read %q, want the last value saved", row.Value)
	}
	if took := time.Since(began); took > time.Second {
		t.Errorf("took %v: it went through the retries meant for a locked database", took)
	}
	save(t, "after")
	if row, err = GetTable[healRow]().Get("settings"); err != nil || row.Value != "after" {
		t.Errorf("after the repair: %v, %v", row, err)
	}
}

// Beyond repair: start again empty rather than fail for ever.
func TestAnUnreadableDatabaseIsReplaced(t *testing.T) {
	path := inTempDir(t)
	save(t, "gone")
	for _, file := range files(t, filepath.Join(path, "*")) {
		if filepath.Base(file) == "LOCK" {
			continue
		}
		if err := os.WriteFile(file, []byte("not a database"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	save(t, "new")
	row, err := GetTable[healRow]().Get("settings")
	if err != nil || row.Value != "new" {
		t.Fatalf("still unusable: %v, %v", row, err)
	}
}

// The app and the tunnel share this file, and one waits while the other has it
// open. That is not damage: nothing may be repaired or removed.
func TestALockedDatabaseIsWaitedFor(t *testing.T) {
	path := inTempDir(t)
	save(t, "kept")
	holder, err := leveldb.OpenFile(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(300*time.Millisecond, func() { holder.Close() })
	row, err := GetTable[healRow]().Get("settings")
	if err != nil || row.Value != "kept" {
		t.Fatalf("got %v, %v", row, err)
	}
}
