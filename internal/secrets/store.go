// Package secrets is Bulkhead's encrypted secret store.
//
// Values live in a SQLite database, each encrypted with AES-256-GCM under a
// random data key (DEK). The database file alone reveals nothing: the DEK is
// stored only wrapped (encrypted) by one or more key sources, such as the
// macOS Keychain, a key file supplied by a service manager, or a
// passphrase. Unlocking means unwrapping the DEK with any one of them.
//
// A locked store still lists secret names and timestamps, never values.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // pure-Go driver, registered as "sqlite"
)

var (
	ErrLocked         = errors.New("secret store is locked")
	ErrNotInitialized = errors.New("secret store is not initialized")
	ErrInitialized    = errors.New("secret store is already initialized")
	ErrNotFound       = errors.New("secret not found")
	ErrWrongKey       = errors.New("key does not unlock this secret store")
	ErrNoHosts        = errors.New("a secret needs at least one host it may be sent to")
	ErrBound          = errors.New("secret already has hosts; set its value again to change them")
	ErrNoSuchHost     = errors.New("no such host")
)

const dekSize = 32 // AES-256

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)

// ValidName reports whether name can be used for a secret.
func ValidName(name string) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("invalid secret name %q: use lowercase letters, digits, '.', '_' or '-'", name)
	}
	return nil
}

// Info describes a stored secret without its value.
type Info struct {
	Name string `json:"name"`
	// Hosts the secret may be sent to; nil for a secret stored before
	// secrets had hosts (see Bind).
	Hosts     []string  `json:"hosts"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// Secret is a decrypted secret and the hosts it may be sent to.
type Secret struct {
	Value []byte
	Hosts []string // nil: stored before secrets had hosts; not usable until bound
}

type Store struct {
	db *sql.DB

	mu  sync.RWMutex
	dek []byte // nil while locked
}

// Open opens or creates the store at path. It starts locked.
func Open(path string) (*Store, error) {
	// Create the file with owner-only permissions before SQLite touches it.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // one writer; the daemon is the only user
	if _, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS keys (
			source  TEXT PRIMARY KEY,
			params  BLOB,
			nonce   BLOB NOT NULL,
			wrapped BLOB NOT NULL
		);
		CREATE TABLE IF NOT EXISTS secrets (
			name       TEXT PRIMARY KEY,
			nonce      BLOB NOT NULL,
			ciphertext BLOB NOT NULL,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			hosts      TEXT
		);`); err != nil {
		db.Close()
		return nil, fmt.Errorf("prepare secret store: %w", err)
	}
	if err := addHostsColumn(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("upgrade secret store: %w", err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error {
	s.Lock()
	return s.db.Close()
}

// Methods lists the key sources that can unlock the store, e.g.
// ["keychain", "passphrase"]. Empty means not initialized.
func (s *Store) Methods() ([]string, error) {
	rows, err := s.db.Query(`SELECT source FROM keys ORDER BY source`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var src string
		if err := rows.Scan(&src); err != nil {
			return nil, err
		}
		out = append(out, src)
	}
	return out, rows.Err()
}

func (s *Store) Initialized() (bool, error) {
	m, err := s.Methods()
	return len(m) > 0, err
}

// Init creates a new data key, wraps it with every given source and leaves
// the store unlocked. Adding more than one source gives a backup way in.
func (s *Store) Init(sources ...KeySource) error {
	if len(sources) == 0 {
		return errors.New("at least one key source is required")
	}
	if ok, err := s.Initialized(); err != nil {
		return err
	} else if ok {
		return ErrInitialized
	}
	dek := make([]byte, dekSize)
	if _, err := rand.Read(dek); err != nil {
		return err
	}
	for _, src := range sources {
		if err := s.wrap(src, dek); err != nil {
			s.db.Exec(`DELETE FROM keys`) // leave no half-initialized store
			return fmt.Errorf("%s: %w", src.ID(), err)
		}
	}
	s.mu.Lock()
	s.dek = dek
	s.mu.Unlock()
	return nil
}

// AddMethod wraps the current data key with another source. The store must
// be unlocked. An existing entry for the same source is replaced.
func (s *Store) AddMethod(src KeySource) error {
	dek, err := s.key()
	if err != nil {
		return err
	}
	return s.wrap(src, dek)
}

// RemoveMethod removes a key source. The last one cannot be removed.
func (s *Store) RemoveMethod(id string) error {
	methods, err := s.Methods()
	if err != nil {
		return err
	}
	if len(methods) == 1 && methods[0] == id {
		return errors.New("cannot remove the only way to unlock the store")
	}
	old, err := s.params(id)
	if err != nil {
		return err
	}
	res, err := s.db.Exec(`DELETE FROM keys WHERE source = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("no %s unlock method", id)
	}
	forgetKeychainKey(id, old)
	return nil
}

// params returns a source's stored parameters, or nil if it has none.
func (s *Store) params(id string) ([]byte, error) {
	var params []byte
	err := s.db.QueryRow(`SELECT params FROM keys WHERE source = ?`, id).Scan(&params)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return params, err
}

// forgetKeychainKey deletes the keychain item behind a removed or replaced
// keychain method, so no stale key is left in the user's keychain.
func forgetKeychainKey(id string, params []byte) {
	if id != (Keychain{}).ID() || params == nil {
		return
	}
	var p keychainParams
	if unmarshalParams(params, &p) == nil && p.Account != "" {
		keychainDelete(keychainService, p.Account)
	}
}

func (s *Store) wrap(src KeySource, dek []byte) error {
	old, err := s.params(src.ID())
	if err != nil {
		return err
	}
	kek, params, err := src.NewKey()
	if err != nil {
		return err
	}
	nonce, wrapped, err := seal(kek, dek, []byte("bulkhead dek "+src.ID()))
	if err != nil {
		return err
	}
	if _, err = s.db.Exec(`INSERT OR REPLACE INTO keys (source, params, nonce, wrapped) VALUES (?, ?, ?, ?)`,
		src.ID(), params, nonce, wrapped); err != nil {
		return err
	}
	forgetKeychainKey(src.ID(), old) // replaced: the old item is unreachable
	return nil
}

// Unlock unwraps the data key with src.
func (s *Store) Unlock(src KeySource) error {
	dek, err := s.unwrap(src)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.dek = dek
	s.mu.Unlock()
	return nil
}

// HasMethod reports whether the store can be unlocked by the source id.
func (s *Store) HasMethod(id string) (bool, error) {
	rows, err := s.db.Query(`SELECT 1 FROM keys WHERE source = ?`, id)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	return rows.Next(), rows.Err()
}

func (s *Store) unwrap(src KeySource) ([]byte, error) {
	var params, nonce, wrapped []byte
	err := s.db.QueryRow(`SELECT params, nonce, wrapped FROM keys WHERE source = ?`, src.ID()).
		Scan(&params, &nonce, &wrapped)
	if errors.Is(err, sql.ErrNoRows) {
		if ok, _ := s.Initialized(); !ok {
			return nil, ErrNotInitialized
		}
		return nil, fmt.Errorf("the store has no %s unlock method", src.ID())
	}
	if err != nil {
		return nil, err
	}
	kek, err := src.Key(params)
	if err != nil {
		return nil, err
	}
	dek, err := open(kek, nonce, wrapped, []byte("bulkhead dek "+src.ID()))
	if err != nil {
		return nil, ErrWrongKey
	}
	return dek, nil
}

// Verify checks that src unlocks the store, without changing whether it is
// locked. It proves possession of a key, for example the recovery key
// before unlock methods may change.
func (s *Store) Verify(src KeySource) error {
	_, err := s.unwrap(src)
	return err
}

// Lock forgets the data key.
func (s *Store) Lock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.dek {
		s.dek[i] = 0
	}
	s.dek = nil
}

func (s *Store) Locked() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.dek == nil
}

func (s *Store) key() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.dek == nil {
		return nil, ErrLocked
	}
	return s.dek, nil
}

// addHostsColumn upgrades a store created before secrets had hosts.
func addHostsColumn(db *sql.DB) error {
	rows, err := db.Query(`SELECT name FROM pragma_table_info('secrets') WHERE name = 'hosts'`)
	if err != nil {
		return err
	}
	has := rows.Next()
	rows.Close()
	if has {
		return nil
	}
	_, err = db.Exec(`ALTER TABLE secrets ADD COLUMN hosts TEXT`)
	return err
}

// aad binds a ciphertext to its secret's name and hosts, so rows cannot be
// swapped and the hosts cannot be edited in the database: either breaks
// decryption. hosts is nil only for secrets stored before hosts existed.
func aad(name string, hosts []string) []byte {
	if hosts == nil {
		return []byte("bulkhead secret " + name)
	}
	return []byte("bulkhead secret v2 " + name + "\x00" + strings.Join(hosts, ","))
}

// canonicalHosts lowercases, sorts and deduplicates hosts. Callers
// validate hostnames; this only refuses what would make the encoding
// ambiguous.
func canonicalHosts(hosts []string) ([]string, error) {
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || strings.ContainsAny(h, ",\x00 ") {
			return nil, fmt.Errorf("invalid host %q", h)
		}
		out = append(out, h)
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) == 0 {
		return nil, ErrNoHosts
	}
	return out, nil
}

// Set stores a value and the hosts it may be sent to. Changing hosts
// requires the value, so nothing that can only reach the store's API can
// redirect a secret it does not know.
func (s *Store) Set(name string, value []byte, hosts []string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	hosts, err := canonicalHosts(hosts)
	if err != nil {
		return err
	}
	dek, err := s.key()
	if err != nil {
		return err
	}
	return s.write(dek, name, value, hosts, true)
}

func (s *Store) write(dek []byte, name string, value []byte, hosts []string, touch bool) error {
	nonce, ct, err := seal(dek, value, aad(name, hosts))
	if err != nil {
		return err
	}
	hj, err := json.Marshal(hosts)
	if err != nil {
		return err
	}
	now := time.Now().UnixNano()
	update := "nonce = excluded.nonce, ciphertext = excluded.ciphertext, hosts = excluded.hosts"
	if touch {
		update += ", updated_at = excluded.updated_at"
	}
	_, err = s.db.Exec(`
		INSERT INTO secrets (name, nonce, ciphertext, created_at, updated_at, hosts) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET `+update,
		name, nonce, ct, now, now, string(hj))
	return err
}

// Get decrypts a secret and verifies its hosts.
func (s *Store) Get(name string) (Secret, error) {
	dek, err := s.key()
	if err != nil {
		return Secret{}, err
	}
	var nonce, ct []byte
	var hostsJSON sql.NullString
	err = s.db.QueryRow(`SELECT nonce, ciphertext, hosts FROM secrets WHERE name = ?`, name).Scan(&nonce, &ct, &hostsJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return Secret{}, fmt.Errorf("%w: %s", ErrNotFound, name)
	}
	if err != nil {
		return Secret{}, err
	}
	hosts, err := parseHosts(hostsJSON)
	if err != nil {
		return Secret{}, fmt.Errorf("secret %s: %w", name, err)
	}
	v, err := open(dek, nonce, ct, aad(name, hosts))
	if err != nil {
		return Secret{}, fmt.Errorf("secret %s failed to decrypt or its hosts were altered; the store may be damaged: %w", name, err)
	}
	return Secret{Value: v, Hosts: hosts}, nil
}

// RemoveHosts narrows the hosts a secret may be sent to and returns the
// remaining ones. Unlike adding a host, this needs no value: it can only
// reduce where the secret goes. It refuses to remove the last host (delete
// the secret instead) or a host the secret does not have.
func (s *Store) RemoveHosts(name string, remove []string) ([]string, error) {
	remove, err := canonicalHosts(remove)
	if err != nil {
		return nil, err
	}
	sec, err := s.Get(name)
	if err != nil {
		return nil, err
	}
	if sec.Hosts == nil {
		return nil, fmt.Errorf("secret %s has no hosts yet; set it again with --host", name)
	}
	for _, h := range remove {
		if !slices.Contains(sec.Hosts, h) {
			return nil, fmt.Errorf("%w: secret %s is not sent to %s", ErrNoSuchHost, name, h)
		}
	}
	left := slices.DeleteFunc(slices.Clone(sec.Hosts), func(h string) bool { return slices.Contains(remove, h) })
	if len(left) == 0 {
		return nil, fmt.Errorf("%w: that would leave secret %s with no hosts; delete it instead", ErrNoHosts, name)
	}
	dek, err := s.key()
	if err != nil {
		return nil, err
	}
	return left, s.write(dek, name, sec.Value, left, false)
}

// Bind gives hosts to a secret stored before secrets had them. It is the
// one-time upgrade of such secrets; afterwards hosts are added only with
// the value (Set) and removed with RemoveHosts.
func (s *Store) Bind(name string, hosts []string) error {
	hosts, err := canonicalHosts(hosts)
	if err != nil {
		return err
	}
	sec, err := s.Get(name)
	if err != nil {
		return err
	}
	if sec.Hosts != nil {
		return fmt.Errorf("%s: %w", name, ErrBound)
	}
	dek, err := s.key()
	if err != nil {
		return err
	}
	return s.write(dek, name, sec.Value, hosts, false)
}

func parseHosts(v sql.NullString) ([]string, error) {
	if !v.Valid {
		return nil, nil
	}
	var hosts []string
	if err := json.Unmarshal([]byte(v.String), &hosts); err != nil || hosts == nil {
		return nil, errors.New("unreadable hosts")
	}
	return hosts, nil
}

func (s *Store) Delete(name string) error {
	res, err := s.db.Exec(`DELETE FROM secrets WHERE name = ?`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: %s", ErrNotFound, name)
	}
	return nil
}

// List returns every secret's name and timestamps. It works while locked.
func (s *Store) List() ([]Info, error) {
	rows, err := s.db.Query(`SELECT name, created_at, updated_at, hosts FROM secrets ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Info
	for rows.Next() {
		var i Info
		var c, u int64
		var hosts sql.NullString
		if err := rows.Scan(&i.Name, &c, &u, &hosts); err != nil {
			return nil, err
		}
		// Informational: Get verifies the hosts against the ciphertext.
		i.Hosts, _ = parseHosts(hosts)
		i.CreatedAt, i.UpdatedAt = time.Unix(0, c).UTC(), time.Unix(0, u).UTC()
		out = append(out, i)
	}
	return out, rows.Err()
}

// Has reports whether a secret exists. It works while locked.
func (s *Store) Has(name string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM secrets WHERE name = ?`, name).Scan(&n)
	return n > 0, err
}

func seal(key, plaintext, ad []byte) (nonce, ciphertext []byte, err error) {
	aead, err := newAEAD(key)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return nonce, aead.Seal(nil, nonce, plaintext, ad), nil
}

func open(key, nonce, ciphertext, ad []byte) ([]byte, error) {
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ciphertext, ad)
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// marshalParams and unmarshalParams store per-source parameters (salts,
// keychain account names) as JSON.
func marshalParams(v any) ([]byte, error) { return json.Marshal(v) }

func unmarshalParams(b []byte, v any) error {
	if len(b) == 0 {
		return errors.New("missing key parameters")
	}
	return json.Unmarshal(b, v)
}
