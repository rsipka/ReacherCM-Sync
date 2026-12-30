package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// OrganizationMessageLimit bounds the current messages of one organization.
const OrganizationMessageLimit = 20

var ErrOrganizationMessage = errors.New("organization message not found")
var ErrOrganizationMessageLimit = errors.New("organization message limit reached")

type OrganizationMessage struct {
	ID         string
	Title      string
	Body       string
	Persistent bool
	// Until is the last day the message is shown, YYYY-MM-DD, or empty.
	Until     string
	Author    string
	CreatedAt time.Time
}

// DeviceMessage is a current message as a member's app receives it.
type DeviceMessage struct {
	ID               string    `json:"id"`
	OrganizationID   string    `json:"organization_id"`
	OrganizationName string    `json:"organization_name"`
	Title            string    `json:"title"`
	Body             string    `json:"body"`
	Persistent       bool      `json:"persistent"`
	Until            string    `json:"until,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	Seen             bool      `json:"seen"`
}

// The app compares the last day with its local date. Keep a message until
// that day has ended in every time zone.
const messageCurrent = `(m.until_day IS NULL OR m.until_day >= (now() AT TIME ZONE 'UTC' - interval '12 hours')::date)`

func manageOrganizationMessages(ctx context.Context, tx pgx.Tx, org string, accountID int64) error {
	if _, err := lockOrganization(ctx, tx, org); err != nil {
		return err
	}
	role, err := organizationRole(ctx, tx, org, accountID)
	if err != nil {
		return err
	}
	if role == "member" {
		return ErrOrganizationRole
	}
	return nil
}

// OrganizationMessages lists the current messages for an owner or admin.
func (s *Store) OrganizationMessages(ctx context.Context, org string, accountID int64) ([]OrganizationMessage, error) {
	var messages []OrganizationMessage
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := manageOrganizationMessages(ctx, tx, org, accountID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT m.id::text,m.title,m.body,m.persistent,COALESCE(m.until_day::text,''),m.author,m.created_at
			FROM organization_messages m WHERE m.organization_id=$1 AND `+messageCurrent+` ORDER BY m.created_at DESC,m.id`, org)
		if err != nil {
			return err
		}
		messages, err = pgx.CollectRows(rows, pgx.RowToStructByPos[OrganizationMessage])
		return err
	})
	return messages, err
}

// PostOrganizationMessage uses the title, body, persistent and until values.
func (s *Store) PostOrganizationMessage(ctx context.Context, org string, accountID int64, message OrganizationMessage) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := manageOrganizationMessages(ctx, tx, org, accountID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM organization_messages m WHERE m.organization_id=$1 AND NOT `+messageCurrent, org); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM organization_messages WHERE organization_id=$1`, org).Scan(&count); err != nil {
			return err
		}
		if count >= OrganizationMessageLimit {
			return ErrOrganizationMessageLimit
		}
		if _, err := tx.Exec(ctx, `INSERT INTO organization_messages(organization_id,title,body,persistent,until_day,author)
			VALUES($1,$2,$3,$4,NULLIF($5::text,'')::date,(SELECT username FROM accounts WHERE id=$6))`,
			org, message.Title, message.Body, message.Persistent, message.Until, accountID); err != nil {
			return err
		}
		return recordOrganizationEvent(ctx, tx, org, accountID, "Message posted", message.Title, "", "")
	})
}

func (s *Store) RemoveOrganizationMessage(ctx context.Context, org string, accountID int64, id string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := manageOrganizationMessages(ctx, tx, org, accountID); err != nil {
			return err
		}
		var title string
		err := tx.QueryRow(ctx, `DELETE FROM organization_messages WHERE id=$1 AND organization_id=$2 RETURNING title`, id, org).Scan(&title)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrOrganizationMessage
		}
		if err != nil {
			return err
		}
		return recordOrganizationEvent(ctx, tx, org, accountID, "Message removed", title, "", "")
	})
}

// DeviceMessagePageSize keeps a full page of the longest messages below the
// app's 2 MiB limit for a response.
const DeviceMessagePageSize = 50

// MessageCursor is the last message of a page. It stays valid when that
// message is removed or marked seen before the next page is read.
type MessageCursor struct {
	CreatedAt time.Time
	ID        string
}

// DeviceMessages lists the current messages of every organization the
// device's account belongs to, newest first, with whether the account has
// seen them. With unseen, one-time messages the account has seen are left out
// before the page is cut, so they cannot crowd out others. The returned
// cursor is nil on the last page.
func (s *Store) DeviceMessages(ctx context.Context, token string, unseen bool, after *MessageCursor) ([]DeviceMessage, *MessageCursor, error) {
	account, _, err := s.DeviceAccount(ctx, token)
	if err != nil {
		return nil, nil, err
	}
	var afterTime *time.Time
	var afterID *string
	if after != nil {
		afterTime, afterID = &after.CreatedAt, &after.ID
	}
	rows, err := s.pool.Query(ctx, `SELECT m.id::text,o.id::text,o.name,m.title,m.body,m.persistent,COALESCE(m.until_day::text,''),m.created_at,
		r.message_id IS NOT NULL
		FROM organization_messages m JOIN organizations o ON o.id=m.organization_id
		JOIN organization_members member ON member.organization_id=o.id AND member.account_id=$1
		LEFT JOIN organization_message_receipts r ON r.message_id=m.id AND r.account_id=$1
		WHERE `+messageCurrent+` AND (NOT $2 OR m.persistent OR r.message_id IS NULL)
		AND ($3::timestamptz IS NULL OR (m.created_at,m.id)<($3::timestamptz,$4::uuid))
		ORDER BY m.created_at DESC,m.id DESC LIMIT $5`, account.ID, unseen, afterTime, afterID, DeviceMessagePageSize+1)
	if err != nil {
		return nil, nil, err
	}
	messages, err := pgx.AppendRows([]DeviceMessage{}, rows, pgx.RowToStructByPos[DeviceMessage])
	if err != nil || len(messages) <= DeviceMessagePageSize {
		return messages, nil, err
	}
	messages = messages[:DeviceMessagePageSize]
	last := messages[len(messages)-1]
	return messages, &MessageCursor{CreatedAt: last.CreatedAt, ID: last.ID}, nil
}

// MarkMessageSeen records that a member's account has been shown a message.
func (s *Store) MarkMessageSeen(ctx context.Context, token, id string) error {
	account, _, err := s.DeviceAccount(ctx, token)
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Hold the message so a removal cannot race the receipt.
		var found int
		err := tx.QueryRow(ctx, `SELECT 1 FROM organization_messages m
			JOIN organization_members member ON member.organization_id=m.organization_id AND member.account_id=$2
			WHERE m.id=$1 FOR KEY SHARE OF m`, id, account.ID).Scan(&found)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrOrganizationMessage
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO organization_message_receipts(message_id,account_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, id, account.ID)
		return err
	})
}
