package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	// LinkAgentLimit caps the agents of one organization.
	LinkAgentLimit = 64
	// LinkEnrollLifetime is how long a one-time agent code works.
	LinkEnrollLifetime = 15 * time.Minute
	// LinkOnlineWindow is how recently an agent must have checked in to count as online.
	LinkOnlineWindow = 90 * time.Second
)

var (
	ErrLinkAgent         = errors.New("Reacher Link agent not found")
	ErrLinkAgentName     = errors.New("an agent in this organization already uses that name")
	ErrLinkAgentLimit    = errors.New("organization agent limit reached")
	ErrLinkCode          = errors.New("invalid or expired agent code")
	ErrLinkAccess        = errors.New("no access to this agent")
	ErrLinkTwoFactor     = errors.New("two-factor sign-in is required for Reacher Link")
	ErrLinkAgentInactive = errors.New("agent is not linked yet")
	ErrLinkAgentAddress  = errors.New("agent address not allowed")
)

// LinkAgent is an agent as organization owners and admins manage it.
type LinkAgent struct {
	ID            string
	Organization  string
	Name          string
	Mode          string
	Access        string
	Allow         string
	Networks      string
	Members       []string
	Hostname      string
	LastAddress   string
	Version       string
	Platform      string
	Enrolled      bool
	CodeActive    bool
	LastSeen      *time.Time
	CreatedAt     time.Time
	PublicKey     []byte
	OrganizationN string
}

// Online reports whether the agent checked in recently.
func (a LinkAgent) Online() bool {
	return a.LastSeen != nil && time.Since(*a.LastSeen) < LinkOnlineWindow
}

// LinkAgentChange is what an owner or admin sets on an agent.
type LinkAgentChange struct {
	Name     string
	Mode     string
	Access   string
	Allow    string
	Networks string
	Members  []string
}

// LinkAddressCheck reports whether an agent with the given address list may
// connect from the current request's address.
type LinkAddressCheck func(networks string) bool

// LinkPassGrant is what the server needs to sign a connect pass.
type LinkPassGrant struct {
	Account Account
	Device  string
	Agent   LinkAgent
}

// linkAccess is true when organization member m may use agent ag.
const linkAccess = `(ag.access='members' OR (ag.access='admins' AND m.role IN ('owner','admin'))
	OR (ag.access='listed' AND EXISTS (SELECT 1 FROM link_agent_members lm WHERE lm.agent_id=ag.id AND lm.account_id=m.account_id)))`

const linkTwoFactor = `(a.mfa_method<>'' OR EXISTS (SELECT 1 FROM passkeys p WHERE p.account_id=a.id))`

func manageLinkAgents(ctx context.Context, tx pgx.Tx, org string, actorID int64) error {
	if _, err := lockOrganization(ctx, tx, org); err != nil {
		return err
	}
	role, err := organizationRole(ctx, tx, org, actorID)
	if err != nil {
		return err
	}
	if role != "owner" && role != "admin" {
		return ErrOrganizationRole
	}
	return nil
}

// LinkAgents lists an organization's agents for its owner and admins.
func (s *Store) LinkAgents(ctx context.Context, org string, actorID int64) ([]LinkAgent, error) {
	agents := []LinkAgent{}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := manageLinkAgents(ctx, tx, org, actorID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT ag.id::text, ag.name, ag.mode, ag.access, ag.allow_list, ag.agent_networks, ag.hostname, ag.last_address, ag.version, ag.platform,
			ag.token_digest IS NOT NULL, ag.enroll_digest IS NOT NULL AND ag.enroll_expires_at > now(), ag.last_seen_at, ag.created_at,
			COALESCE((SELECT array_agg(a.username ORDER BY a.username) FROM link_agent_members lm JOIN accounts a ON a.id=lm.account_id
				WHERE lm.agent_id=ag.id), '{}')
			FROM link_agents ag WHERE ag.organization_id=$1 ORDER BY lower(ag.name)`, org)
		if err != nil {
			return err
		}
		for rows.Next() {
			a := LinkAgent{Organization: org}
			if err := rows.Scan(&a.ID, &a.Name, &a.Mode, &a.Access, &a.Allow, &a.Networks, &a.Hostname, &a.LastAddress, &a.Version, &a.Platform,
				&a.Enrolled, &a.CodeActive, &a.LastSeen, &a.CreatedAt, &a.Members); err != nil {
				return err
			}
			agents = append(agents, a)
		}
		return rows.Err()
	})
	return agents, err
}

func setLinkMembers(ctx context.Context, tx pgx.Tx, org, agent string, usernames []string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM link_agent_members WHERE agent_id=$1`, agent); err != nil {
		return err
	}
	for _, username := range usernames {
		tag, err := tx.Exec(ctx, `INSERT INTO link_agent_members (agent_id, organization_id, account_id)
			SELECT $1, m.organization_id, m.account_id FROM organization_members m JOIN accounts a ON a.id=m.account_id
			WHERE m.organization_id=$2 AND a.username=$3 ON CONFLICT DO NOTHING`, agent, org, username)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM link_agent_members lm JOIN accounts a ON a.id=lm.account_id
				WHERE lm.agent_id=$1 AND a.username=$2)`, agent, username).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return ErrOrganization
			}
		}
	}
	return nil
}

func linkNameConflict(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrLinkAgentName
	}
	return err
}

// CreateLinkAgent adds an agent and returns its ID and one-time code.
func (s *Store) CreateLinkAgent(ctx context.Context, org string, actorID int64, change LinkAgentChange) (string, string, error) {
	code := NewToken()
	var id string
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := manageLinkAgents(ctx, tx, org, actorID); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM link_agents WHERE organization_id=$1`, org).Scan(&count); err != nil {
			return err
		}
		if count >= LinkAgentLimit {
			return ErrLinkAgentLimit
		}
		err := tx.QueryRow(ctx, `INSERT INTO link_agents (organization_id, name, mode, access, allow_list, agent_networks, enroll_digest, enroll_expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id::text`, org, change.Name, change.Mode, change.Access, change.Allow,
			change.Networks, digest(code), time.Now().Add(LinkEnrollLifetime)).Scan(&id)
		if err != nil {
			return linkNameConflict(err)
		}
		if err := setLinkMembers(ctx, tx, org, id, change.Members); err != nil {
			return err
		}
		return recordOrganizationEvent(ctx, tx, org, actorID, "Link agent added", change.Name, "", "")
	})
	return id, code, err
}

// UpdateLinkAgent changes an agent's name, mode, access and allow-list.
func (s *Store) UpdateLinkAgent(ctx context.Context, org string, actorID int64, id string, change LinkAgentChange) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := manageLinkAgents(ctx, tx, org, actorID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE link_agents SET name=$3, mode=$4, access=$5, allow_list=$6, agent_networks=$7
			WHERE id=$1 AND organization_id=$2`, id, org, change.Name, change.Mode, change.Access, change.Allow, change.Networks)
		if err != nil {
			return linkNameConflict(err)
		}
		if tag.RowsAffected() == 0 {
			return ErrLinkAgent
		}
		if err := setLinkMembers(ctx, tx, org, id, change.Members); err != nil {
			return err
		}
		return recordOrganizationEvent(ctx, tx, org, actorID, "Link agent changed", change.Name, "", "")
	})
}

// RemoveLinkAgent deletes an agent. Its token stops working at once.
func (s *Store) RemoveLinkAgent(ctx context.Context, org string, actorID int64, id string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := manageLinkAgents(ctx, tx, org, actorID); err != nil {
			return err
		}
		var name string
		err := tx.QueryRow(ctx, `DELETE FROM link_agents WHERE id=$1 AND organization_id=$2 RETURNING name`, id, org).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrLinkAgent
		}
		if err != nil {
			return err
		}
		return recordOrganizationEvent(ctx, tx, org, actorID, "Link agent removed", name, "", "")
	})
}

// IssueLinkAgentCode replaces an agent's link with a new one-time code, for
// example after the machine was reinstalled. The old agent stops working.
func (s *Store) IssueLinkAgentCode(ctx context.Context, org string, actorID int64, id string) (string, error) {
	code := NewToken()
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := manageLinkAgents(ctx, tx, org, actorID); err != nil {
			return err
		}
		var name string
		err := tx.QueryRow(ctx, `UPDATE link_agents SET enroll_digest=$3, enroll_expires_at=$4, token_digest=NULL, public_key=NULL,
			last_seen_at=NULL WHERE id=$1 AND organization_id=$2 RETURNING name`,
			id, org, digest(code), time.Now().Add(LinkEnrollLifetime)).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrLinkAgent
		}
		if err != nil {
			return err
		}
		return recordOrganizationEvent(ctx, tx, org, actorID, "Link agent code issued", name, "", "")
	})
	return code, err
}

// EnrollLinkAgent consumes a one-time code and binds the agent's key.
func (s *Store) EnrollLinkAgent(ctx context.Context, code string, publicKey []byte, hostname, version, platform, address string, allowed LinkAddressCheck) (LinkAgent, string, error) {
	var agent LinkAgent
	if !ValidToken(code) || len(publicKey) != 32 {
		return agent, "", ErrLinkCode
	}
	token := NewToken()
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var networks string
		err := tx.QueryRow(ctx, `SELECT agent_networks FROM link_agents WHERE enroll_digest=$1 AND enroll_expires_at > now() FOR UPDATE`,
			digest(code)).Scan(&networks)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrLinkCode
		}
		if err != nil {
			return err
		}
		// The code stays valid, so the agent can be linked from an allowed address.
		if !allowed(networks) {
			return ErrLinkAgentAddress
		}
		err = tx.QueryRow(ctx, `UPDATE link_agents SET enroll_digest=NULL, enroll_expires_at=NULL, token_digest=$2, public_key=$3,
			hostname=$4, version=$5, platform=$6, last_address=$7, enrolled_at=now(), last_seen_at=now()
			WHERE enroll_digest=$1
			RETURNING id::text, organization_id::text, name, mode`,
			digest(code), digest(token), publicKey, hostname, version, platform, address).Scan(&agent.ID, &agent.Organization, &agent.Name, &agent.Mode)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO organization_audit (organization_id, actor, action, subject) VALUES ($1, $2, 'Link agent linked', $3)`,
			agent.Organization, hostname, agent.Name)
		return err
	})
	return agent, token, err
}

// AuthenticateLinkAgent resolves an agent token to the agent's ID and the
// addresses it may connect from.
func (s *Store) AuthenticateLinkAgent(ctx context.Context, token string) (string, string, error) {
	if !ValidToken(token) {
		return "", "", ErrLinkAgent
	}
	var id, networks string
	err := s.pool.QueryRow(ctx, `SELECT id::text, agent_networks FROM link_agents WHERE token_digest=$1`, digest(token)).Scan(&id, &networks)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", ErrLinkAgent
	}
	return id, networks, err
}

// LinkAgentConfig records an agent's check-in and returns its rules and the
// accounts that may use it now.
func (s *Store) LinkAgentConfig(ctx context.Context, token, version, platform, address string, allowed LinkAddressCheck) (LinkAgent, []int64, error) {
	var agent LinkAgent
	accounts := []int64{}
	if !ValidToken(token) {
		return agent, nil, ErrLinkAgent
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT agent_networks FROM link_agents WHERE token_digest=$1 FOR UPDATE`, digest(token)).Scan(&agent.Networks)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrLinkAgent
		}
		if err != nil {
			return err
		}
		if !allowed(agent.Networks) {
			return ErrLinkAgentAddress
		}
		err = tx.QueryRow(ctx, `UPDATE link_agents SET last_seen_at=now(), last_address=$4,
			version=CASE WHEN $2<>'' THEN $2 ELSE version END, platform=CASE WHEN $3<>'' THEN $3 ELSE platform END
			WHERE token_digest=$1 RETURNING id::text, organization_id::text, name, mode, access, allow_list`,
			digest(token), version, platform, address).Scan(&agent.ID, &agent.Organization, &agent.Name, &agent.Mode, &agent.Access, &agent.Allow)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT m.account_id FROM link_agents ag
			JOIN organization_members m ON m.organization_id=ag.organization_id
			JOIN accounts a ON a.id=m.account_id
			WHERE ag.id=$1 AND a.suspended_at IS NULL AND `+linkAccess+` ORDER BY m.account_id`, agent.ID)
		if err != nil {
			return err
		}
		accounts, err = pgx.AppendRows(accounts, rows, pgx.RowTo[int64])
		return err
	})
	return agent, accounts, err
}

// DeviceLinkAgents lists the linked agents a device's account may use.
func (s *Store) DeviceLinkAgents(ctx context.Context, token string) ([]LinkAgent, error) {
	account, _, err := s.DeviceAccount(ctx, token)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT ag.id::text, ag.organization_id::text, o.name, ag.name, ag.mode, ag.allow_list, ag.public_key, ag.last_seen_at
		FROM link_agents ag JOIN organizations o ON o.id=ag.organization_id
		JOIN organization_members m ON m.organization_id=ag.organization_id AND m.account_id=$1
		WHERE ag.token_digest IS NOT NULL AND `+linkAccess+` ORDER BY lower(o.name), lower(ag.name)`, account.ID)
	if err != nil {
		return nil, err
	}
	agents := []LinkAgent{}
	for rows.Next() {
		var a LinkAgent
		if err := rows.Scan(&a.ID, &a.Organization, &a.OrganizationN, &a.Name, &a.Mode, &a.Allow, &a.PublicKey, &a.LastSeen); err != nil {
			return nil, err
		}
		agents = append(agents, a)
	}
	return agents, rows.Err()
}

// AuthorizeLinkPass checks that a device's account may connect through an
// agent: it must be allowed by the agent's access rule and use two-factor sign-in.
func (s *Store) AuthorizeLinkPass(ctx context.Context, token, agentID string) (LinkPassGrant, error) {
	var grant LinkPassGrant
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		account, device, err := deviceAccount(ctx, tx, token)
		if err != nil {
			return err
		}
		grant.Account, grant.Device = account, device
		var allowed, twoFactor, linked bool
		a := &grant.Agent
		err = tx.QueryRow(ctx, `SELECT ag.id::text, ag.organization_id::text, o.name, ag.name, ag.mode, ag.allow_list, ag.public_key,
			ag.last_seen_at, ag.token_digest IS NOT NULL, `+linkAccess+`, `+linkTwoFactor+`
			FROM link_agents ag JOIN organizations o ON o.id=ag.organization_id
			JOIN organization_members m ON m.organization_id=ag.organization_id AND m.account_id=$2
			JOIN accounts a ON a.id=m.account_id
			WHERE ag.id=$1 AND a.suspended_at IS NULL`, agentID, account.ID).Scan(&a.ID, &a.Organization, &a.OrganizationN,
			&a.Name, &a.Mode, &a.Allow, &a.PublicKey, &a.LastSeen, &linked, &allowed, &twoFactor)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return ErrLinkAgent
		case err != nil:
			return err
		case !allowed:
			return ErrLinkAccess
		case !twoFactor:
			return ErrLinkTwoFactor
		case !linked:
			return ErrLinkAgentInactive
		}
		return nil
	})
	return grant, err
}

// RecordLinkPass writes an issued pass to the organization's audit log.
func (s *Store) RecordLinkPass(ctx context.Context, org string, accountID int64, subject string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		return recordOrganizationEvent(ctx, tx, org, accountID, "Link connection approved", subject, "", "")
	})
}
