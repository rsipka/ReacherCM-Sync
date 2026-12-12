package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// Why a device cannot claim a vault approval request that still exists.
// Without them every case read as "cancelled or expired" on the device.
var (
	ErrVaultLinkOwnRequest   = errors.New("vault approval request was started on this device")
	ErrVaultLinkOtherAccount = errors.New("vault approval request belongs to another account")
	ErrVaultLinkClaimed      = errors.New("vault approval request is already being approved")
)

type VaultDeviceLink struct {
	ID           string `json:"id"`
	Label        string `json:"label"`
	Platform     string `json:"platform"`
	Commitment   string `json:"commitment"`
	SenderKey    string `json:"senderKey"`
	RecipientKey string `json:"recipientKey"`
	Ciphertext   string `json:"ciphertext"`
}

func (s *Store) VaultDeviceLinks(ctx context.Context, token string) ([]VaultDeviceLink, error) {
	links := []VaultDeviceLink{}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		account, device, err := deviceAccount(ctx, tx, token)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT l.id, d.label, d.platform, l.commitment
			FROM vault_device_links l JOIN devices d ON d.id=l.recipient
			WHERE d.account_id=$1 AND d.id<>$2 AND d.revoked_at IS NULL
			AND l.approver IS NULL AND l.expires_at>now() ORDER BY l.expires_at`, account.ID, device)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var link VaultDeviceLink
			if err := rows.Scan(&link.ID, &link.Label, &link.Platform, &link.Commitment); err != nil {
				return err
			}
			links = append(links, link)
		}
		return rows.Err()
	})
	return links, err
}

// ChangeVaultDeviceLink applies one authenticated transition. The account lock
// orders transitions with device revocation, account suspension and password changes.
func (s *Store) ChangeVaultDeviceLink(ctx context.Context, token, action, id, value string) (VaultDeviceLink, error) {
	link := VaultDeviceLink{ID: id}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx); err != nil {
			return err
		}
		account, device, err := deviceAccount(ctx, tx, token)
		if err != nil {
			return err
		}
		if action == "start" {
			if _, err := tx.Exec(ctx, `DELETE FROM vault_device_links WHERE expires_at<=now() OR recipient=$1`, device); err != nil {
				return err
			}
			link.ID = NewToken()
			_, err := tx.Exec(ctx, `INSERT INTO vault_device_links(id,recipient,commitment,expires_at)
				VALUES($1,$2,$3,now()+interval '5 minutes')`, link.ID, device, value)
			return err
		}
		var recipient, approver string
		err = tx.QueryRow(ctx, `SELECT l.recipient, COALESCE(l.approver,''), l.commitment,
				COALESCE(l.sender_key,''), COALESCE(l.recipient_key,''), COALESCE(l.ciphertext,'')
			FROM vault_device_links l JOIN devices d ON d.id=l.recipient
			LEFT JOIN devices a ON a.id=l.approver
			WHERE l.id=$1 AND d.account_id=$2 AND d.revoked_at IS NULL
			AND (a.id IS NULL OR a.revoked_at IS NULL) AND l.expires_at>now() FOR UPDATE OF l`,
			id, account.ID).Scan(&recipient, &approver, &link.Commitment, &link.SenderKey, &link.RecipientKey, &link.Ciphertext)
		if errors.Is(err, pgx.ErrNoRows) {
			if action == "claim" {
				return otherAccountVaultLink(ctx, tx, id)
			}
			return ErrGrant
		}
		if err != nil {
			return err
		}
		switch {
		case action == "claim" && recipient == device:
			return ErrVaultLinkOwnRequest
		case action == "claim" && approver != "":
			return ErrVaultLinkClaimed
		case action == "claim":
			_, err = tx.Exec(ctx, `UPDATE vault_device_links SET approver=$2,sender_key=$3 WHERE id=$1`, id, device, value)
		case action == "reveal" && recipient == device && approver != "" && link.RecipientKey == "":
			_, err = tx.Exec(ctx, `UPDATE vault_device_links SET recipient_key=$2 WHERE id=$1`, id, value)
		case action == "deliver" && approver == device && link.RecipientKey != "" && link.Ciphertext == "":
			_, err = tx.Exec(ctx, `UPDATE vault_device_links SET ciphertext=$2 WHERE id=$1`, id, value)
		case action == "status" && (recipient == device || approver == device):
			// Keep encrypted delivery available until the phone confirms local import.
		case action == "cancel" && (recipient == device || approver == device):
			_, err = tx.Exec(ctx, `DELETE FROM vault_device_links WHERE id=$1`, id)
		default:
			return ErrGrant
		}
		return err
	})
	return link, err
}

// otherAccountVaultLink tells a device that scanned a live request of another
// account so, instead of calling it expired. Only a device holding the
// request's random id (from its QR code) can ask.
func otherAccountVaultLink(ctx context.Context, tx pgx.Tx, id string) error {
	var live bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM vault_device_links l JOIN devices d ON d.id=l.recipient
		WHERE l.id=$1 AND l.expires_at>now() AND d.revoked_at IS NULL)`, id).Scan(&live)
	if err != nil {
		return err
	}
	if live {
		return ErrVaultLinkOtherAccount
	}
	return ErrGrant
}
