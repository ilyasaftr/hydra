// Copyright © 2024 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package sql

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/gofrs/uuid"
	"github.com/pkg/errors"
	"github.com/tidwall/gjson"

	"github.com/ory/hydra/v2/fosite"
	"github.com/ory/hydra/v2/oauth2"
	"github.com/ory/x/otelx"
	"github.com/ory/x/sqlcon"
	"github.com/ory/x/sqlxx"
	"github.com/ory/x/stringsx"
)

const (
	sqlTableDeviceAuthCodes tableName = "hydra_oauth2_device_auth_codes"
)

type DeviceRequestSQL struct {
	ID                string               `db:"device_code_signature"`
	UserCodeID        string               `db:"user_code_signature"`
	NID               uuid.UUID            `db:"nid"`
	Request           string               `db:"request_id"`
	ConsentChallenge  sql.NullString       `db:"challenge_id"`
	RequestedAt       time.Time            `db:"requested_at"`
	Client            string               `db:"client_id"`
	Scopes            string               `db:"scope"`
	GrantedScope      string               `db:"granted_scope"`
	RequestedAudience string               `db:"requested_audience"`
	GrantedAudience   string               `db:"granted_audience"`
	Form              string               `db:"form_data"`
	Subject           string               `db:"subject"`
	DeviceCodeActive  bool                 `db:"device_code_active"`
	UserCodeState     fosite.UserCodeState `db:"user_code_state"`
	Session           []byte               `db:"session_data"`
	// InternalExpiresAt denormalizes the expiry from the session to additionally store it as a row.
	InternalExpiresAt sqlxx.NullTime `db:"expires_at" json:"-"`
}

func (r DeviceRequestSQL) TableName() string {
	return string(sqlTableDeviceAuthCodes)
}

func (r *DeviceRequestSQL) toRequest(ctx context.Context, session fosite.Session, p *Persister) (_ *fosite.DeviceRequest, err error) {
	ctx, span := p.r.Tracer(ctx).Tracer().Start(ctx, "persistence.sql.DeviceRequestSQL.toRequest")
	defer otelx.End(span, &err)

	sess := r.Session
	if !gjson.ValidBytes(sess) {
		var err error
		sess, err = p.r.KeyCipher().Decrypt(ctx, string(sess), nil)
		if err != nil {
			return nil, errors.WithStack(err)
		}
	}

	if session != nil {
		if err := json.Unmarshal(sess, session); err != nil {
			return nil, errors.WithStack(err)
		}
	} else {
		p.l.Debugf("Got an empty session in toRequest")
	}

	c, err := p.GetClient(ctx, r.Client)
	if err != nil {
		return nil, err
	}

	val, err := url.ParseQuery(r.Form)
	if err != nil {
		return nil, errors.WithStack(err)
	}

	return &fosite.DeviceRequest{
		UserCodeState: r.UserCodeState,
		Request: fosite.Request{
			ID:          r.Request,
			RequestedAt: r.RequestedAt,
			// ExpiresAt does not need to be populated as we get the expiry time from the session.
			Client:            c,
			RequestedScope:    stringsx.Splitx(r.Scopes, "|"),
			GrantedScope:      stringsx.Splitx(r.GrantedScope, "|"),
			RequestedAudience: stringsx.Splitx(r.RequestedAudience, "|"),
			GrantedAudience:   stringsx.Splitx(r.GrantedAudience, "|"),
			Form:              val,
			Session:           session,
		},
	}, nil
}

func (p *Persister) sqlDeviceSchemaFromRequest(ctx context.Context, deviceCodeSignature, userCodeSignature string, r fosite.DeviceRequester, expiresAt time.Time) (*DeviceRequestSQL, error) {
	subject := ""
	if r.GetSession() == nil {
		p.l.Debugf("Got an empty session in sqlSchemaFromRequest")
	} else {
		subject = r.GetSession().GetSubject()
	}

	session, err := json.Marshal(r.GetSession())
	if err != nil {
		return nil, errors.WithStack(err)
	}

	if p.r.Config().EncryptSessionData(ctx) {
		ciphertext, err := p.r.KeyCipher().Encrypt(ctx, session, nil)
		if err != nil {
			return nil, errors.WithStack(err)
		}
		session = []byte(ciphertext)
	}

	var challenge sql.NullString
	rr, ok := r.GetSession().(*oauth2.Session)
	if !ok && r.GetSession() != nil {
		return nil, errors.Errorf("Expected request to be of type *Session, but got: %T", r.GetSession())
	} else if ok {
		if len(rr.ConsentChallenge) > 0 {
			challenge = sql.NullString{Valid: true, String: rr.ConsentChallenge}
		}
	}

	return &DeviceRequestSQL{
		Request:           r.GetID(),
		ConsentChallenge:  challenge,
		ID:                deviceCodeSignature,
		UserCodeID:        userCodeSignature,
		RequestedAt:       r.GetRequestedAt(),
		InternalExpiresAt: sqlxx.NullTime(expiresAt),
		Client:            r.GetClient().GetID(),
		Scopes:            strings.Join(r.GetRequestedScopes(), "|"),
		GrantedScope:      strings.Join(r.GetGrantedScopes(), "|"),
		GrantedAudience:   strings.Join(r.GetGrantedAudience(), "|"),
		RequestedAudience: strings.Join(r.GetRequestedAudience(), "|"),
		Form:              r.GetRequestForm().Encode(),
		Session:           session,
		Subject:           subject,
		DeviceCodeActive:  true,
		UserCodeState:     r.GetUserCodeState(),
	}, nil
}

// CreateDeviceCodeSession creates a new device code session and stores it in the database. Implements DeviceAuthStorage.
func (p *Persister) CreateDeviceAuthSession(ctx context.Context, deviceCodeSignature, userCodeSignature string, requester fosite.DeviceRequester) (err error) {
	ctx, span := p.r.Tracer(ctx).Tracer().Start(ctx, "persistence.sql.CreateDeviceCodeSession")
	defer otelx.End(span, &err)

	req, err := p.sqlDeviceSchemaFromRequest(ctx, deviceCodeSignature, userCodeSignature, requester, requester.GetSession().GetExpiresAt(fosite.DeviceCode).UTC())
	if err != nil {
		return err
	}

	if err := sqlcon.HandleError(p.CreateWithNetwork(ctx, req)); errors.Is(err, sqlcon.ErrConcurrentUpdate()) {
		return errors.Wrap(fosite.ErrSerializationFailure, err.Error())
	} else if errors.Is(err, sqlcon.ErrUniqueViolation()) {
		return errors.Wrap(fosite.ErrExistingUserCodeSignature, err.Error())
	} else if err != nil {
		return err
	}

	return nil
}

// GetDeviceCodeSession returns a device code session from the database. Implements DeviceAuthStorage.
func (p *Persister) GetDeviceCodeSession(ctx context.Context, signature string, session fosite.Session) (_ fosite.DeviceRequester, err error) {
	ctx, span := p.r.Tracer(ctx).Tracer().Start(ctx, "persistence.sql.GetDeviceCodeSession")
	defer otelx.End(span, &err)

	r := DeviceRequestSQL{}
	if err = p.QueryWithNetwork(ctx).Where("device_code_signature = ?", signature).First(&r); errors.Is(err, sql.ErrNoRows) {
		return nil, errors.WithStack(fosite.ErrNotFound)
	} else if err != nil {
		return nil, sqlcon.HandleError(err)
	}

	if !r.DeviceCodeActive {
		fr, err := r.toRequest(ctx, session, p)
		if err != nil {
			return nil, err
		}
		// Consumed code: return the request with the invalidated error so
		// the token handler can revoke the tokens issued from it.
		return fr, errors.WithStack(fosite.ErrInvalidatedDeviceCode)
	}

	return r.toRequest(ctx, session, p)
}

// InvalidateDeviceCodeSession consumes a device code exactly once.
// Implements DeviceAuthStorage. The conditional update is atomic: of two
// concurrent redemptions only one flips device_code_active and proceeds to
// issue tokens, the other affects zero rows and fails. The row is retained
// (inactive) so a later presentation of the same code is detected as reuse
// until the janitor collects it.
func (p *Persister) InvalidateDeviceCodeSession(ctx context.Context, signature string) (err error) {
	ctx, span := p.r.Tracer(ctx).Tracer().Start(ctx, "persistence.sql.InvalidateDeviceCodeSession")
	defer otelx.End(span, &err)

	/* #nosec G201 table is static */
	count, err := p.Connection(ctx).RawQuery(
		fmt.Sprintf("UPDATE %s SET device_code_active = ? WHERE device_code_signature = ? AND nid = ? AND device_code_active = ?", sqlTableDeviceAuthCodes),
		false, signature, p.NetworkID(ctx), true,
	).ExecWithCount()
	if err != nil {
		return sqlcon.HandleError(err)
	}
	if count == 0 {
		return errors.WithStack(fosite.ErrInvalidatedDeviceCode)
	}
	return nil
}

// FlushInactiveDeviceCodes deletes consumed or expired device code sessions
// older than notAfter. Consumed rows must survive long enough for reuse
// detection, so callers pass a cutoff in the past via --keep-if-younger.
func (p *Persister) FlushInactiveDeviceCodes(ctx context.Context, notAfter time.Time, limit int, batchSize int) (err error) {
	ctx, span := p.r.Tracer(ctx).Tracer().Start(ctx, "persistence.sql.FlushInactiveDeviceCodes")
	defer otelx.End(span, &err)

	if limit <= 0 {
		return nil
	}
	if batchSize <= 0 || batchSize > limit {
		batchSize = limit
	}
	deleted := 0
	for deleted < limit {
		// The double SELECT is necessary because MySQL does not support
		// LIMIT in IN/ALL/ANY/SOME subqueries (same pattern as
		// flushInactiveTokens).
		/* #nosec G201 table and batch size are static/bounded */
		count, err := p.Connection(ctx).RawQuery(
			fmt.Sprintf(`DELETE FROM %s WHERE device_code_signature IN (
				SELECT device_code_signature FROM (SELECT device_code_signature FROM %s WHERE expires_at < ? AND nid = ? ORDER BY expires_at LIMIT %d) AS s
			)`, sqlTableDeviceAuthCodes, sqlTableDeviceAuthCodes, min(batchSize, limit-deleted)),
			notAfter.UTC(), p.NetworkID(ctx),
		).ExecWithCount()
		if err != nil {
			return sqlcon.HandleError(err)
		}
		if count == 0 {
			break
		}
		deleted += count
	}
	return nil
}

// GetUserCodeSession returns a user code session from the database. Implements FositeStorer.
func (p *Persister) GetUserCodeSession(ctx context.Context, signature string, session fosite.Session) (_ fosite.DeviceRequester, err error) {
	ctx, span := p.r.Tracer(ctx).Tracer().Start(ctx, "persistence.sql.GetUserCodeSession")
	defer otelx.End(span, &err)

	r := DeviceRequestSQL{}
	if session == nil {
		session = oauth2.NewSessionWithCustomClaims(ctx, p.r.Config(), "")
	}

	if err = p.QueryWithNetwork(ctx).Where("user_code_signature = ?", signature).First(&r); errors.Is(err, sql.ErrNoRows) {
		return nil, errors.WithStack(fosite.ErrNotFound)
	} else if err != nil {
		return nil, sqlcon.HandleError(err)
	}

	fr, err := r.toRequest(ctx, session, p)
	if err != nil {
		return nil, err
	}

	if r.UserCodeState != fosite.UserCodeUnused {
		return fr, errors.WithStack(fosite.ErrInactiveToken)
	}

	return fr, err
}

// GetDeviceCodeSessionByRequestID returns a device code session from the database. Implements FositeStorer.
func (p *Persister) GetDeviceCodeSessionByRequestID(ctx context.Context, requestID string, session fosite.Session) (_ fosite.DeviceRequester, deviceCodeSignature string, err error) {
	ctx, span := p.r.Tracer(ctx).Tracer().Start(ctx, "persistence.sql.GetDeviceCodeSessionByRequestID")
	defer otelx.End(span, &err)

	r := DeviceRequestSQL{}
	if err = p.QueryWithNetwork(ctx).Where("request_id = ?", requestID).First(&r); errors.Is(err, sql.ErrNoRows) {
		return nil, "", errors.WithStack(fosite.ErrNotFound)
	} else if err != nil {
		return nil, "", sqlcon.HandleError(err)
	}

	if !r.DeviceCodeActive {
		fr, err := r.toRequest(ctx, session, p)
		if err != nil {
			return nil, "", err
		}
		return fr, r.ID, errors.WithStack(fosite.ErrInactiveToken)
	}

	fr, err := r.toRequest(ctx, session, p)
	if err != nil {
		return nil, "", err
	}
	return fr, r.ID, nil
}

// UpdateDeviceCodeSessionBySignature updates a device code session by the device_code signature. Implements FositeStorer.
func (p *Persister) UpdateDeviceCodeSessionBySignature(ctx context.Context, signature string, requester fosite.DeviceRequester) (err error) {
	ctx, span := p.r.Tracer(ctx).Tracer().Start(ctx, "persistence.sql.UpdateDeviceCodeSessionBySignature")
	defer otelx.End(span, &err)

	req, err := p.sqlDeviceSchemaFromRequest(ctx, signature, "", requester, requester.GetSession().GetExpiresAt(fosite.DeviceCode).UTC())
	if err != nil {
		return err
	}

	stmt := fmt.Sprintf(
		"UPDATE %s SET granted_scope=?, granted_audience=?, session_data=?, user_code_state=?, subject=?, challenge_id=? WHERE device_code_signature=? AND nid = ?",
		sqlTableDeviceAuthCodes,
	)

	/* #nosec G201 table is static */
	return sqlcon.HandleError(
		p.Connection(ctx).RawQuery(stmt,
			req.GrantedScope, req.GrantedAudience,
			req.Session, req.UserCodeState,
			req.Subject, req.ConsentChallenge,
			signature, p.NetworkID(ctx),
		).Exec(),
	)
}
