package fastvuln

import (
	"log/slog"
	"time"

	"github.com/NSXBet/fastvuln/packages/fastvuln/datasource"
	"github.com/NSXBet/fastvuln/packages/fastvuln/events"
	"github.com/NSXBet/fastvuln/packages/fastvuln/localdb"
	"github.com/NSXBet/fastvuln/packages/fastvuln/vulndb"
)

// DefaultName is the local database name used when Options.Name is empty.
const DefaultName = datasource.OSVName

// Options configures Open.
type Options struct {
	// CacheDir is the root holding local databases; empty means
	// $FASTVULN_CACHE_DIR, else the user cache directory + /fastvuln.
	CacheDir string
	// Name of the local database under CacheDir; empty means DefaultName.
	// One name holds one advisory database.
	Name string
	// Logger receives progress and diagnostics; nil means slog.Default().
	Logger *slog.Logger
	// Now is the clock; nil means time.Now. Tests set it.
	Now func() time.Time
}

// DB is a local vulnerability database. Methods are safe for concurrent
// use; concurrent Syncs of the same database are safe too (the install is
// atomic) but wasteful.
type DB struct {
	local  *localdb.DB
	logger *slog.Logger
	now    func() time.Time
}

// Open returns the local database described by opts. The database need
// not exist yet: Check then answers every query unknown with reason
// no_database, and Sync creates it.
func Open(opts Options) (*DB, error) {
	root := opts.CacheDir
	if root == "" {
		var err error
		if root, err = localdb.DefaultRoot(); err != nil {
			return nil, err
		}
	}
	name := opts.Name
	if name == "" {
		name = DefaultName
	}
	local, err := localdb.Open(root, name)
	if err != nil {
		return nil, err
	}
	db := &DB{local: local, logger: opts.Logger, now: opts.Now}
	if db.logger == nil {
		db.logger = slog.Default()
	}
	if db.now == nil {
		db.now = time.Now
	}
	local.Now = db.now
	return db, nil
}

// Dir is the directory holding this database.
func (db *DB) Dir() string { return db.local.Dir }

// LogDir is the metrics log's directory (events.Dir), shared by every
// database of the user: $FASTVULN_LOG_DIR, else the user's state
// directory. "" when there is none to find.
func (db *DB) LogDir() string {
	d, _ := events.Dir()
	return d
}

// State describes the installed database: where it came from, when it was
// built and last confirmed current. It returns an error wrapping
// localdb.ErrMissing when nothing is installed.
func (db *DB) State() (*localdb.State, error) { return db.local.State() }

// Verify checks every file of the installed database against the hashes
// in its manifest.
func (db *DB) Verify() error { return db.local.Verify() }

// Engine opens the installed database for direct queries (vulndb.Engine
// Check and Lookup), memory-mapped. ecosystems empty maps every ecosystem.
// Close the engine when done; a Sync meanwhile does not disturb it.
func (db *DB) Engine(ecosystems ...string) (*vulndb.Engine, error) {
	e, _, err := db.local.Engine(ecosystems, db.logger)
	return e, err
}
