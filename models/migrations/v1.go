package migrations

import "xorm.io/xorm"

// The migration declares its own beans: migrations must not import models/*
// (depguard), and the table names have to stay plural like in the models.

// mUser is an account mirrored from the identity provider.
type mUser struct {
	ID            int64  `xorm:"pk autoincr"`
	ForgejoID     int64  `xorm:"INDEX NOT NULL DEFAULT 0"`
	Login         string `xorm:"VARCHAR(64) NOT NULL UNIQUE"`
	Email         string `xorm:"VARCHAR(255)"`
	FullName      string `xorm:"VARCHAR(255)"`
	AvatarURL     string `xorm:"TEXT"`
	Role          string `xorm:"VARCHAR(16) NOT NULL DEFAULT 'user'"`
	Status        string `xorm:"VARCHAR(16) NOT NULL DEFAULT 'active'"`
	InvitedBy     int64  `xorm:"NOT NULL DEFAULT 0"`
	LastLoginUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix   int64  `xorm:"NOT NULL DEFAULT 0"`
	UpdatedUnix   int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (mUser) TableName() string { return "users" }

// mInvite is a one-time invitation: the panel hands out a link, the invitee
// signs in through the IdP and the invite is burned on the first login.
type mInvite struct {
	ID          int64  `xorm:"pk autoincr"`
	TokenHash   string `xorm:"VARCHAR(64) NOT NULL UNIQUE"`
	Email       string `xorm:"VARCHAR(255)"`
	Role        string `xorm:"VARCHAR(16) NOT NULL DEFAULT 'user'"`
	CreatedBy   int64  `xorm:"NOT NULL DEFAULT 0"`
	ExpiresUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	UsedUnix    int64  `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (mInvite) TableName() string { return "invites" }

// mNode is a data-plane host: it runs the protocol engines and reports usage.
type mNode struct {
	ID           int64  `xorm:"pk autoincr"`
	Name         string `xorm:"VARCHAR(64) NOT NULL UNIQUE"`
	TokenHash    string `xorm:"VARCHAR(64) NOT NULL UNIQUE"`
	Version      string `xorm:"VARCHAR(32)"`
	Status       string `xorm:"VARCHAR(16) NOT NULL DEFAULT 'offline'"`
	LastError    string `xorm:"TEXT"`
	LastSeenUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix  int64  `xorm:"NOT NULL DEFAULT 0"`
	UpdatedUnix  int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (mNode) TableName() string { return "nodes" }

// mEndpoint is one protocol configuration on one node: a room link plus the
// transport for olcrtc, a listen port plus TLS for hysteria, and so on. The
// protocol-specific part lives in Config as JSON, so a new protocol needs no
// schema change.
type mEndpoint struct {
	ID          int64  `xorm:"pk autoincr"`
	NodeID      int64  `xorm:"INDEX NOT NULL"`
	Name        string `xorm:"VARCHAR(64) NOT NULL"`
	Protocol    string `xorm:"VARCHAR(32) NOT NULL"`
	Enabled     bool   `xorm:"NOT NULL DEFAULT false"`
	Config      string `xorm:"TEXT"`
	CreatedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	UpdatedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (mEndpoint) TableName() string { return "endpoints" }

// mSubscription is one device credential: the secret the client imports and
// the panel tracks. SecretEnc is the protocol secret sealed with the panel key.
type mSubscription struct {
	ID           int64  `xorm:"pk autoincr"`
	UserID       int64  `xorm:"INDEX NOT NULL"`
	EndpointID   int64  `xorm:"INDEX NOT NULL"`
	Label        string `xorm:"VARCHAR(64) NOT NULL"`
	SecretEnc    string `xorm:"TEXT"`
	KeyID        string `xorm:"VARCHAR(32) INDEX"`
	Token        string `xorm:"VARCHAR(64) NOT NULL UNIQUE"`
	Enabled      bool   `xorm:"NOT NULL DEFAULT true"`
	CreatedUnix  int64  `xorm:"NOT NULL DEFAULT 0"`
	RevokedUnix  int64  `xorm:"NOT NULL DEFAULT 0"`
	LastSeenUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	BytesUp      int64  `xorm:"NOT NULL DEFAULT 0"`
	BytesDown    int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (mSubscription) TableName() string { return "subscriptions" }

// mUsageHour is the hourly traffic roll-up the charts and the admin report read.
type mUsageHour struct {
	ID             int64 `xorm:"pk autoincr"`
	SubscriptionID int64 `xorm:"INDEX NOT NULL"`
	HourUnix       int64 `xorm:"INDEX NOT NULL"`
	Up             int64 `xorm:"NOT NULL DEFAULT 0"`
	Down           int64 `xorm:"NOT NULL DEFAULT 0"`
}

func (mUsageHour) TableName() string { return "usage_hours" }

// mSession is one continuous period of activity of a subscription: a gap
// longer than the session window opens a new row. It answers "who was online
// and when" without keeping every poll sample.
type mSession struct {
	ID             int64  `xorm:"pk autoincr"`
	SubscriptionID int64  `xorm:"INDEX NOT NULL"`
	StartedUnix    int64  `xorm:"NOT NULL DEFAULT 0"`
	LastUnix       int64  `xorm:"INDEX NOT NULL DEFAULT 0"`
	Up             int64  `xorm:"NOT NULL DEFAULT 0"`
	Down           int64  `xorm:"NOT NULL DEFAULT 0"`
	Remote         string `xorm:"VARCHAR(64)"`
}

func (mSession) TableName() string { return "sessions" }

// mAudit is the append-only trail of privileged actions.
type mAudit struct {
	ID          int64  `xorm:"pk autoincr"`
	ActorID     int64  `xorm:"NOT NULL DEFAULT 0"`
	ActorLogin  string `xorm:"VARCHAR(64)"`
	Action      string `xorm:"VARCHAR(64) NOT NULL"`
	Target      string `xorm:"VARCHAR(128)"`
	Details     string `xorm:"TEXT"`
	IP          string `xorm:"VARCHAR(64)"`
	CreatedUnix int64  `xorm:"INDEX NOT NULL DEFAULT 0"`
}

func (mAudit) TableName() string { return "audit_log" }

// mTelegramLink binds a Telegram chat to an account.
type mTelegramLink struct {
	UserID     int64  `xorm:"pk"`
	ChatID     int64  `xorm:"UNIQUE NOT NULL"`
	Username   string `xorm:"VARCHAR(64)"`
	LinkedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (mTelegramLink) TableName() string { return "telegram_links" }

// mTelegramCode is the one-time code the web panel shows and the bot accepts.
type mTelegramCode struct {
	ID          int64  `xorm:"pk autoincr"`
	UserID      int64  `xorm:"INDEX NOT NULL"`
	CodeHash    string `xorm:"VARCHAR(64) NOT NULL UNIQUE"`
	ExpiresUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	UsedUnix    int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (mTelegramCode) TableName() string { return "telegram_codes" }

// mSetting is the runtime key/value store: bot token, panel title, and every
// other knob an admin flips without a redeploy.
type mSetting struct {
	Key         string `xorm:"VARCHAR(64) pk"`
	Value       string `xorm:"TEXT"`
	UpdatedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (mSetting) TableName() string { return "settings" }

func v1CreateTables(x *xorm.Engine) error {
	return x.Sync(
		new(mUser), new(mInvite), new(mNode), new(mEndpoint), new(mSubscription),
		new(mUsageHour), new(mSession), new(mAudit), new(mTelegramLink), new(mTelegramCode),
		new(mSetting),
	)
}
