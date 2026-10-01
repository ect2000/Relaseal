#!/usr/bin/env sh
# Project-local PostgreSQL for development (trust auth, localhost only, port 54329).
# Usage: sh scripts/db-local.sh init|start|stop
set -e
DIR=.data/pg
PORT=${PGPORT_LOCAL:-54329}
case "$1" in
  init)
    initdb -D "$DIR" -U relaseal -A trust -E UTF8 --locale=C
    pg_ctl -D "$DIR" -o "-p $PORT -c listen_addresses=localhost" -l .data/pg.log start -w
    for db in relaseal relaseal_test relaseal_e2e; do psql -h localhost -p "$PORT" -U relaseal -d postgres -c "create database $db" || true; done
    DATABASE_URL=postgres://relaseal@localhost:$PORT/relaseal npx tsx scripts/db-migrate.ts ;;
  start) pg_ctl -D "$DIR" -o "-p $PORT -c listen_addresses=localhost" -l .data/pg.log start -w ;;
  stop) pg_ctl -D "$DIR" stop ;;
  *) echo "usage: $0 init|start|stop"; exit 1 ;;
esac
