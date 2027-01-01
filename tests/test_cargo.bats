#!/usr/bin/env bats

CONTAINER_NAME="mirrorlist-test-postgres"
POSTGRES_PASSWORD="test_password"
DB_NAME="test_db"
DB_PORT="${DB_PORT:-5432}"

setup_file() {
    # Start PostgreSQL container
    podman run --detach \
        --name "${CONTAINER_NAME}" \
        --env POSTGRES_PASSWORD="${POSTGRES_PASSWORD}" \
        --publish "${DB_PORT}:5432" \
        registry.access.redhat.com/hi/postgresql:latest

    # Wait for PostgreSQL to be ready.
    #
    # Ask over TCP and not over the unix socket. While initializing the
    # database the entrypoint starts a temporary server with
    # listen_addresses='' on the same socket and stops it again before
    # starting the real one, so a check on the socket can succeed on a
    # server which is about to go away. The temporary server cannot answer
    # on TCP, which makes this wait for the real one.
    for _ in $(seq 1 60); do
        if podman exec "${CONTAINER_NAME}" \
            pg_isready -h localhost -U postgres 2>/dev/null; then
            break
        fi
        sleep 1
    done

    if ! podman exec "${CONTAINER_NAME}" pg_isready -h localhost -U postgres; then
        echo "PostgreSQL did not come up" >&2
        podman logs "${CONTAINER_NAME}" >&2
        return 1
    fi

    # Create database and load schema
    podman exec "${CONTAINER_NAME}" createdb -U postgres "${DB_NAME}"
    podman exec -i "${CONTAINER_NAME}" psql -U postgres -d "${DB_NAME}" \
        < testdata/database-setup.sql
}

teardown_file() {
    podman rm -f "${CONTAINER_NAME}" || true
}

@test "cargo build" {
    cargo build --verbose
}

@test "cargo clippy" {
    cargo clippy --all-targets --verbose -- -D warnings
}

@test "cargo fmt check" {
    cargo fmt --check
}

@test "cargo test" {
    TEST_DATABASE_URL="postgresql://postgres:${POSTGRES_PASSWORD}@localhost:${DB_PORT}/${DB_NAME}" \
        cargo test --verbose -- --test-threads=1
}

@test "exclusion filters end to end" {
    local database_url="postgresql://postgres:${POSTGRES_PASSWORD}@localhost:${DB_PORT}/${DB_NAME}"

    podman exec -i "${CONTAINER_NAME}" psql -U postgres -d "${DB_NAME}" \
        < testdata/database-setup.sql >/dev/null 2>&1
    podman exec -i "${CONTAINER_NAME}" psql -v ON_ERROR_STOP=1 -U postgres -d "${DB_NAME}" \
        < testdata/e2e-exclusion-setup.sql

    local work
    work=$(mktemp -d)
    printf 'DB_URL=%s\n' "$database_url" > "$work/generator.cfg"
    printf '10.0.0.0/8 64500\n' > "$work/global_netblocks.txt"
    printf 'XA,EU\nXB,EU\nXC,AS\n' > "$work/country_continent.csv"

    ./target/debug/generate-mirrorlist-cache \
        -c "$work/generator.cfg" -o "$work/cache.proto"

    local port=$((20000 + RANDOM % 20000))
    ./target/debug/mirrorlist-server \
        --listen 127.0.0.1 --port "$port" --minimum 1 \
        -c "$work/cache.proto" \
        -g "$work/global_netblocks.txt" \
        --cccsv "$work/country_continent.csv" \
        --geoip testdata/GeoIP2-Country-Test.mmdb \
        -l "$work/mirrorlist.log" >"$work/server.out" 2>&1 &
    local server_pid=$!

    local url="http://127.0.0.1:${port}/mirrorlist?path=test/topdir/repodata&ip=203.0.113.5"
    local ready=
    for _ in $(seq 1 50); do
        if curl --silent --fail --output "$work/body" "${url}&country=global"; then
            ready=1
            break
        fi
        sleep 0.1
    done
    if [ -z "$ready" ]; then
        cat "$work/server.out" >&2
        kill "$server_pid" 2>/dev/null || true
        rm -rf "$work"
        return 1
    fi

    local body
    body=$(cat "$work/body")
    [[ "$body" == *"http://mirror-xa.example/pub/repodata/"* ]]
    [[ "$body" == *"http://mirror-xb.example/pub/repodata/"* ]]
    [[ "$body" == *"http://mirror-xc.example/pub/repodata/"* ]]
    [[ "$body" == *"http://mirror-xb6.example/pub/repodata/"* ]]
    [[ "$body" != *"excluded"* ]]

    # Excluding a country removes that mirror; the others stay.
    body=$(curl --silent --fail "${url}&country=global,-XA")
    [[ "$body" == *"excluded countries = XA "* ]]
    [[ "$body" != *"mirror-xa.example"* ]]
    [[ "$body" == *"mirror-xb.example"* ]]

    # Host 104 never opted into ASN clients, but its own ASN excludes it.
    body=$(curl --silent --fail "${url}&country=global&asn=-64503")
    [[ "$body" == *"excluded asns = 64503 "* ]]
    [[ "$body" != *"mirror-xb6.example"* ]]
    [[ "$body" == *"mirror-xa.example"* ]]

    # The mirror's own resolved IPv6 address is matched by the netblock.
    body=$(curl --silent --fail "${url}&country=global&netblock=-2001:db8::/32")
    [[ "$body" == *"excluded netblocks = 2001:db8::/32 "* ]]
    [[ "$body" != *"mirror-xb6.example"* ]]
    [[ "$body" == *"mirror-xb.example"* ]]

    # Excluding the client's own country falls back to the continent and
    # does not announce the removed country in the header.
    body=$(curl --silent --fail "${url}&country=-XA")
    [[ "$body" == *"excluded countries = XA "* ]]
    [[ "$body" != *"country = XA "* ]]
    [[ "$body" == *"mirror-xb.example"* ]]

    # The same exclusion through a repository redirect.
    body=$(curl --silent --fail "http://127.0.0.1:${port}/mirrorlist?repo=alias-repo&arch=x86_64&ip=203.0.113.5&country=global,-XA")
    [[ "$body" == *"excluded countries = XA "* ]]
    [[ "$body" != *"mirror-xa.example"* ]]
    [[ "$body" == *"mirror-xb.example"* ]]

    kill "$server_pid"
    wait "$server_pid" 2>/dev/null || true
    rm -rf "$work"
}
