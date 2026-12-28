package db

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// Панель ходит в Postgres через pgbouncer в transaction-режиме: без simple
// protocol часть запросов с параметрами падает с 08P01 и панель отвечает 500.
func TestSimpleProtocolDSN(t *testing.T) {
	tests := []struct {
		name string
		dsn  string
		want string
	}{
		{
			name: "url без параметров",
			dsn:  "postgresql://vpn:pw@pg-grm-pooler-rw.postgres.svc.cluster.local:5432/vpn_prod",
			want: "postgresql://vpn:pw@pg-grm-pooler-rw.postgres.svc.cluster.local:5432/vpn_prod?default_query_exec_mode=simple_protocol",
		},
		{
			name: "url с параметрами",
			dsn:  "postgresql://vpn:pw@host:5432/db?sslmode=require",
			want: "postgresql://vpn:pw@host:5432/db?sslmode=require&default_query_exec_mode=simple_protocol",
		},
		{
			name: "ключ-значение",
			dsn:  "host=host user=vpn dbname=db",
			want: "host=host user=vpn dbname=db?default_query_exec_mode=simple_protocol",
		},
		{
			name: "параметр уже есть из секрета платформы",
			dsn:  "postgresql://vpn:pw@host:5432/db?default_query_exec_mode=simple_protocol",
			want: "postgresql://vpn:pw@host:5432/db?default_query_exec_mode=simple_protocol",
		},
		{
			name: "другой режим не перетираем",
			dsn:  "postgresql://vpn:pw@host:5432/db?default_query_exec_mode=exec",
			want: "postgresql://vpn:pw@host:5432/db?default_query_exec_mode=exec",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, simpleProtocolDSN(test.dsn))
			assert.Equal(t, 1, strings.Count(simpleProtocolDSN(test.dsn), "default_query_exec_mode="))
		})
	}
}
