package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"regexp"

	"github.com/jackc/pgx/v5"
)

const (
	TerminalHistoryPageSize       = 64
	TerminalHistoryRecordBytes    = 32 << 10
	TerminalHistoryStorageBytes   = 256 << 20
	terminalHistoryRecordOverhead = 128
)

var (
	ErrTerminalHistoryCursor = errors.New("terminal history cursor changed")
	ErrTerminalHistoryQuota  = errors.New("terminal history storage limit reached")
	ErrTerminalHistoryRecord = errors.New("terminal history record moved to a different run")
)

type TerminalHistoryRecord struct {
	ID         string `json:"id"`
	RunID      string `json:"run_id,omitempty"`
	Deleted    bool   `json:"deleted"`
	Ciphertext []byte `json:"ciphertext"`
}

// TerminalHistoryCursor identifies a revision and its position in this
// stream's history. A restored database may reuse a revision number.
type TerminalHistoryCursor struct {
	Revision int64  `json:"revision"`
	Anchor   string `json:"anchor"`
}

var terminalHistoryAnchor = regexp.MustCompile(`^[0-9a-f]{32}$`)

func (c TerminalHistoryCursor) Valid() bool {
	return (c.Revision == 0 && c.Anchor == "") || (c.Revision > 0 && terminalHistoryAnchor.MatchString(c.Anchor))
}

type TerminalHistoryPage struct {
	Cursor  TerminalHistoryCursor   `json:"cursor"`
	Records []TerminalHistoryRecord `json:"records"`
	HasMore bool                    `json:"has_more"`
}

func terminalHistoryOwner(ctx context.Context, tx pgx.Tx, token, vaultID string) (int64, error) {
	account, _, err := deviceAccount(ctx, tx, token)
	if err != nil {
		return 0, err
	}
	var accountID int64
	// Serialize against vault removal while accessing the corresponding stream.
	err = tx.QueryRow(ctx, `SELECT account_id FROM personal_vault_bundles
		WHERE account_id=$1 AND vault_id=$2 FOR KEY SHARE`, account.ID, vaultID).Scan(&accountID)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrVaultBundleMissing
	}
	return accountID, err
}

func (s *Store) TerminalHistory(ctx context.Context, token, vaultID string, after TerminalHistoryCursor) (TerminalHistoryPage, error) {
	page := TerminalHistoryPage{Records: []TerminalHistoryRecord{}}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		account, err := terminalHistoryOwner(ctx, tx, token, vaultID)
		if err != nil {
			return err
		}
		var head int64
		// Keep the head and rows from the same committed state. A page can
		// safely skip revisions superseded by a newer record or deletion.
		err = tx.QueryRow(ctx, `SELECT revision FROM terminal_history_streams WHERE account_id=$1 FOR SHARE`,
			account).Scan(&head)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		page.Cursor, err = terminalHistoryCursor(ctx, tx, account, head)
		if err != nil {
			return err
		}
		if after.Revision > head {
			return ErrTerminalHistoryCursor
		}
		known := page.Cursor
		if after.Revision != head {
			known, err = terminalHistoryCursor(ctx, tx, account, after.Revision)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrTerminalHistoryCursor
			}
			if err != nil {
				return err
			}
		}
		if known != after {
			return ErrTerminalHistoryCursor
		}
		if head == after.Revision {
			return nil
		}
		rows, err := tx.Query(ctx, `SELECT id,COALESCE(run_id,''),deleted,ciphertext,revision,anchor
			FROM terminal_history_records WHERE account_id=$1 AND revision>$2
			ORDER BY revision LIMIT $3`, account, after.Revision, TerminalHistoryPageSize+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		var last TerminalHistoryCursor
		for rows.Next() {
			if len(page.Records) == TerminalHistoryPageSize {
				page.Cursor, page.HasMore = last, true
				break
			}
			var record TerminalHistoryRecord
			if err := rows.Scan(&record.ID, &record.RunID, &record.Deleted, &record.Ciphertext, &last.Revision, &last.Anchor); err != nil {
				return err
			}
			page.Records = append(page.Records, record)
		}
		return rows.Err()
	})
	return page, err
}

// Only still-retained revisions can certify a cursor. If its row was
// superseded, a client can safely replay from zero.
func terminalHistoryCursor(ctx context.Context, tx pgx.Tx, account, revision int64) (TerminalHistoryCursor, error) {
	cursor := TerminalHistoryCursor{Revision: revision}
	if revision == 0 {
		return cursor, nil
	}
	err := tx.QueryRow(ctx, `SELECT anchor FROM terminal_history_records
        WHERE account_id=$1 AND revision=$2`, account, revision).Scan(&cursor.Anchor)
	return cursor, err
}

func (s *Store) WriteTerminalHistory(ctx context.Context, token, vaultID string, expected TerminalHistoryCursor, records []TerminalHistoryRecord) (TerminalHistoryCursor, error) {
	var cursor TerminalHistoryCursor
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		account, err := terminalHistoryOwner(ctx, tx, token, vaultID)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO terminal_history_streams(account_id,vault_id)
            VALUES ($1,$2) ON CONFLICT(account_id) DO NOTHING`, account, vaultID); err != nil {
			return err
		}
		var head, used int64
		if err := tx.QueryRow(ctx, `SELECT revision,storage_bytes FROM terminal_history_streams
            WHERE account_id=$1 FOR UPDATE`, account).Scan(&head, &used); err != nil {
			return err
		}
		cursor, err = terminalHistoryCursor(ctx, tx, account, head)
		if err != nil {
			return err
		}
		if cursor != expected {
			return ErrTerminalHistoryCursor
		}
		next := cursor
		for _, record := range records {
			var random [16]byte
			rand.Read(random[:])
			candidate := TerminalHistoryCursor{Revision: next.Revision + 1, Anchor: hex.EncodeToString(random[:])}
			delta, changed, err := changeTerminalHistory(ctx, tx, account, candidate, record)
			if err != nil {
				return err
			}
			if changed {
				used += delta
				next = candidate
			}
		}
		if used > TerminalHistoryStorageBytes {
			return ErrTerminalHistoryQuota
		}
		if next == cursor {
			return nil
		}
		_, err = tx.Exec(ctx, `UPDATE terminal_history_streams SET revision=$2,storage_bytes=$3
            WHERE account_id=$1`, account, next.Revision, used)
		if err == nil {
			cursor = next
		}
		return err
	})
	return cursor, err
}

func changeTerminalHistory(ctx context.Context, tx pgx.Tx, account int64, cursor TerminalHistoryCursor, record TerminalHistoryRecord) (int64, bool, error) {
	var prior TerminalHistoryRecord
	err := tx.QueryRow(ctx, `SELECT COALESCE(run_id,''),deleted,ciphertext
		FROM terminal_history_records WHERE account_id=$1 AND id=$2`, account, record.ID).
		Scan(&prior.RunID, &prior.Deleted, &prior.Ciphertext)
	delta := int64(len(record.Ciphertext) + terminalHistoryRecordOverhead)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return 0, false, err
	case prior.Deleted:
		return 0, false, nil
	default:
		if !record.Deleted && prior.RunID != record.RunID {
			return 0, false, ErrTerminalHistoryRecord
		}
		if !record.Deleted && bytes.Equal(prior.Ciphertext, record.Ciphertext) {
			return 0, false, nil
		}
		delta = int64(len(record.Ciphertext) - len(prior.Ciphertext))
	}

	if record.Deleted {
		// A run deletion uses the opaque run ID. Remove the children's
		// ciphertext even when the receiving device has never seen them.
		var removed int64
		if err := tx.QueryRow(ctx, `WITH removed AS (
			DELETE FROM terminal_history_records WHERE account_id=$1 AND run_id=$2
			RETURNING octet_length(ciphertext)
		) SELECT COALESCE(sum(octet_length + $3::integer),0) FROM removed`,
			account, record.ID, terminalHistoryRecordOverhead).Scan(&removed); err != nil {
			return 0, false, err
		}
		delta -= removed
	} else {
		var runDeleted bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM terminal_history_records
			WHERE account_id=$1 AND id=$2 AND deleted)`, account, record.RunID).Scan(&runDeleted); err != nil {
			return 0, false, err
		}
		if runDeleted {
			return 0, false, nil
		}
	}

	_, err = tx.Exec(ctx, `INSERT INTO terminal_history_records(account_id,id,run_id,deleted,ciphertext,revision,anchor)
		VALUES ($1,$2,NULLIF($3,''),$4,$5,$6,$7)
		ON CONFLICT(account_id,id) DO UPDATE SET
			run_id=EXCLUDED.run_id,deleted=EXCLUDED.deleted,ciphertext=EXCLUDED.ciphertext,revision=EXCLUDED.revision,anchor=EXCLUDED.anchor`,
		account, record.ID, record.RunID, record.Deleted, record.Ciphertext, cursor.Revision, cursor.Anchor)
	return delta, err == nil, err
}
