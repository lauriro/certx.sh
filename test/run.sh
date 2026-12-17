#!/bin/sh
# Run './test/run.sh up' to generate snapshots

ROOT=$(cd "$(dirname "$0")/.." && pwd) || exit 1
TMP=/tmp/certx-test
KCOV=$CMD   # test/coverage.sh overrides CMD with a kcov wrapper
CMD=certx
. "$ROOT/test/assert.sh"


# Used by certx.sh and the mocks as subprocesses
export CERTX_CONF="$TMP/certx.conf" CERTX_LOG="$TMP/certx.log" PATH="$ROOT/test/mock:$PATH" SUDO_USER=tester TEST_LOG=1

# sleep is a builtin in BusyBox sh, so only a function in the certx.sh shell replaces it.
# MOCK_SLEEP_QUIET hides the bulk waits of the DNS propagation retry loop.
SLEEP='() { [ -n "$MOCK_SLEEP_QUIET" ] || echo "[sleep $1]" >&2; }'

# Deterministic log PIDs: CERTX_PID tracks the per-test counter from assert.sh
if [ -n "$KCOV" ]; then
	# kcov runs certx.sh with bash, which imports functions from the environment
	certx() { CERTX_PID=$SEQ env "BASH_FUNC_sleep%%=$SLEEP" $KCOV "$@"; }
else
	certx() { CERTX_PID=$SEQ sh -efc "sleep$SLEEP; . \"\$0\"" "$ROOT/certx.sh" "$@"; }
fi

# Debug filenames use the real process ID; retain the name and timestamp.
FILTER='s/\(certx-[0-9]*-[0-9]*-\)[0-9][0-9]*\.log/\1PID.log/g'

printf '%s\n' \
	'_terms = YES' \
	'_ca = https://acme-staging-v02.api.letsencrypt.org/directory' \
	'_email = lauri@rooden.ee' \
> "$CERTX_CONF"


Test "No arguments"
Fail 1 "Invalid command" invalidcmd
Test "Help" help
Test "Help ca" help ca
Test "Help dns" help dns
Test "Help eab" help eab
Test "Help order" help order
Test "Help domain" help domain

Check "certx.conf"

Test "Add domain" domain example.com dns manual
Check "certx.conf"

Test "Add domain http" domain sub.example.com http /var/www/html
Check "certx.conf"

Fail 1 "Overwrite domain method" domain example.com dns cloudflare MYTOKEN
Check "certx.conf"

Test "List domains" domain

Test "Add ip" ip 203.0.113.1 http /var/www/html
Check "certx.conf"

Test "List ips" ip

Test "Add cert" cert mycert1 example.com,www.example.com
Check "certx.conf"

Test "Set key_path" cert mycert1 key_path /etc/ssl/mycert1.key
Check "certx.conf"

Test "Set crt_path" cert mycert1 crt_path /etc/ssl/mycert1.crt
Check "certx.conf"

Test "Set post_hook" cert mycert1 post_hook "systemctl reload nginx"
Check "certx.conf"

Test "Add cert with profile" cert profilecert example.com shortlived
Check "certx.conf"

Test "Drop cert with profile" cert profilecert drop
Check "certx.conf"

Test "Add second cert" cert mycert sub.example.com
Check "certx.conf"

Test "List certs" cert

Test "Overwrite cert domains" cert mycert1 example.com
Check "certx.conf"

Test "Drop cert" cert mycert drop
Check "certx.conf"

Test "Drop domain" domain sub.example.com drop
Check "certx.conf"

Test "Drop ip" ip 203.0.113.1 drop
Check "certx.conf"

Test "Renew-all nothing" renew-all

# Non-expiring cert should not be renewed
$CMD cert mycert1 end "Dec 31 23:59:59 2099 GMT"
$CMD cert mycert2 end "Mar 08 12:00:00 2026 GMT"
Test "Renew-all non-expiring" renew-all
$CMD cert mycert1 end ""

Fail 1 "authz-deactivate no URL" authz-deactivate
Fail 1 "retry missing file" retry
Fail 1 "retry invalid file" retry nonexistent.order

Check "certx.log" ".config" "$FILTER"
# --- Order test with mocked curl ---

# Generate test cert for mock response (only if doesn't exist)
[ -f "$ROOT/test/mock/resp/mock-cert.pem" ] || {
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
		-keyout /dev/null -out "$ROOT/test/mock/resp/mock-cert.pem" -days 90 -nodes \
		-subj '/CN=example.com' 2>/dev/null
	# Build cert response (headers + PEM body)
	printf 'HTTP/2 200\nreplay-nonce: mock-nonce-009\n\n' > "$ROOT/test/mock/resp/cert"
	cat "$ROOT/test/mock/resp/mock-cert.pem" >> "$ROOT/test/mock/resp/cert"
}

# Set up mock environment
export MOCK_STATE="$TMP"

Test "Add cert for order" cert testcert example.com

Test "Order cert" cert testcert order

Test "Revoke cert" cert testcert revoke 0

# Filter random keys from config (keys vary per run, dates are deterministic via mock date)
FILTER_CONF='/^_key =/d;/^_jwk/d;/^_thumb/d;/cert .* key =/d'
Check "certx.conf" ".order" "$FILTER_CONF"
Check "certx.log" ".order" "$FILTER"
# --- Test order with pending auth → challenge → valid ---
export MOCK_TEST=pending

# Set up domain with http challenge (reuse existing domain config)
mkdir -p "$TMP/webroot/.well-known/acme-challenge"
$CMD domain example.com http "$TMP/webroot" 2>/dev/null

Test "Add cert for pending auth" cert pendingcert example.com

Test "Order with pending auth" cert pendingcert order

Check "certx.conf" ".pending" "$FILTER_CONF"
Check "certx.log" ".pending" "$FILTER"
# --- Test order with DNS challenge (Cloudflare) ---
export MOCK_TEST=dns
rm -f "$MOCK_STATE"/auth-challenged "$MOCK_STATE"/finalized  # Clean mock state from previous tests

# Set up domain with cloudflare DNS challenge
ln -sf "$ROOT/dns-cloudflare.sh" "$ROOT/certx.sh" "$TMP/"
$CMD domain dns.example.com dns cloudflare TESTTOKEN 2>/dev/null

Test "Add cert for DNS challenge" cert dnscert dns.example.com

# Get the thumb value that will be used, then compute expected TXT for mock dig
# The test will use the existing _thumb from previous tests
THUMB=$(grep "^_thumb = " "$CERTX_CONF" | cut -d' ' -f3)
TOKEN="mock-dns-token"
# Compute VAL the same way certx.sh does: sha256(token.thumb) in base64url
EXPECTED_VAL=$(printf '%s.%s' "$TOKEN" "$THUMB" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=')
export MOCK_DNS_TXT='"'$EXPECTED_VAL'"'

Test "Order with DNS challenge" cert dnscert order

Check "certx.conf" ".dns" "$FILTER_CONF"
Check "certx.log" ".dns" "$FILTER"
# --- Test order with DNS-PERSIST-01 challenge ---
export MOCK_TEST=persist
rm -f "$MOCK_STATE"/auth-challenged "$MOCK_STATE"/finalized

# Set up domain with persist validation
$CMD domain persist.example.com dns-persist 2>/dev/null

Test "Add cert for persist challenge" cert persistcert persist.example.com

# Set MOCK_DNS_PERSIST_TXT to match issuer-domain-name so wait_dns succeeds
export MOCK_DNS_PERSIST_TXT='"mock.acme;accounturi=https://mock.acme/acct/1"'

# Pipe 'y' to stdin to answer the "Done?" prompt on first order
echo y | Test "Order with persist challenge" cert persistcert order

Check "certx.conf" ".persist" "$FILTER_CONF"
Check "certx.log" ".persist" "$FILTER"

# Second order should reuse stored record (no prompt)
rm -f "$MOCK_STATE"/auth-challenged "$MOCK_STATE"/finalized

Test "Order with stored persist record" cert persistcert order

Check "certx.log" ".persist-reuse" "$FILTER"
# --- Test account rollover ---
export MOCK_TEST=""

Test "Account rollover" account-rollover

# Verify key was updated but _kid stayed the same
Check "certx.conf" ".rollover" "$FILTER_CONF"
Check "certx.log" ".rollover" "$FILTER"

# --- Test renew-all with unreachable ARI endpoint (mock returns 404) ---
# Certs with stored ari must fall back to days/% renewal, not be skipped as "0 days"

Test "Renew-all ARI unavailable" renew-all

Check "certx.conf" ".ari" "$FILTER_CONF"
# --- Test post-hook and ftp deploy ---
$CMD cert hookcert example.com 2>/dev/null
$CMD cert hookcert crt_path ftp://mock.acme/certs/hookcert.crt 2>/dev/null
$CMD cert hookcert post_hook "echo post-hook-ran" 2>/dev/null

Test "Order with post-hook and ftp deploy" cert hookcert order

# --- Test ssh deploy ---
$CMD cert sshcert example.com 2>/dev/null
$CMD cert sshcert key_path ssh://user@host/etc/ssl/sshcert.key 2>/dev/null

Test "Order with ssh deploy" cert sshcert order

# --- Test deploy to an unsupported target ---
$CMD cert badpath example.com 2>/dev/null
$CMD cert badpath crt_path relative/path.crt 2>/dev/null

Fail 1 "Deploy to unsupported target" cert badpath order

# --- Test deploy transport failure (mock curl rejects host fail.*) ---
$CMD cert ftpfail example.com 2>/dev/null
$CMD cert ftpfail crt_path ftp://fail.acme/certs/ftpfail.crt 2>/dev/null

Fail 1 "Deploy ftp upload failure" cert ftpfail order

# --- Test renew-all actually renewing an expired cert ---
$CMD cert renewcert example.com 2>/dev/null
$CMD cert renewcert end "Jan 01 00:00:00 2020 GMT" 2>/dev/null

Test "Renew-all renews expired" renew-all 30

# --- Test retry of a saved order file ---
$CMD cert retrycert example.com 2>/dev/null
cp "$ROOT/test/mock/resp/new-order" "$TMP/retrycert.order-test"

Test "Retry saved order" retry retrycert.order-test

# --- Test order that ends in an unusable state ---
export MOCK_TEST=invalid
$CMD cert invalidcert example.com 2>/dev/null

Fail 1 "Order with invalid status" cert invalidcert order

export MOCK_TEST=""

# --- Test DNS propagation timeout (dig never returns the expected TXT) ---
export MOCK_TEST=dns MOCK_SLEEP_QUIET=1 MOCK_DNS_TXT='"never-matches"'
rm -f "$MOCK_STATE"/auth-challenged "$MOCK_STATE"/finalized
$CMD cert timeoutcert dns.example.com 2>/dev/null

Fail 1 "DNS propagation timeout" cert timeoutcert order

unset MOCK_SLEEP_QUIET
export MOCK_TEST=""

# --- Test authorization deactivation ---
Test "Deactivate authorization" authz-deactivate https://mock.acme/authz/1

# A failed request must report the CA response, on stderr and in the log
Fail 1 "Deactivate unknown authorization" authz-deactivate https://mock.acme/nonexistent

Check "certx.log" ".hooks" "$FILTER"
# --- Test account deactivation ---
Test "Account deactivate" account-deactivate

# Verify account config was cleared
Check "certx.conf" ".deactivate" "$FILTER_CONF"

# --- Test ca-reset (must be last - wipes CA config) ---
Test "Ca-reset" ca-reset
Check "certx.conf" ".careset" "$FILTER_CONF"

# --- Test interactive CA setup (ca-reset above wiped the CA config) ---
printf '%s\n\n' https://mock.acme/directory > "$TMP/ca-input"

Test "Configure CA interactively" domain < "$TMP/ca-input"

Check "certx.conf" ".casetup" "$FILTER_CONF"


Fail 1 "Check cert without check_host" cert mycert1 check

Test "Set check_host" cert mycert1 check_host 192.0.2.1:8443 smtp
Check "certx.conf" ".check_host" "$FILTER_CONF"

Fail 1 "Check cert before ordered" cert mycert1 check

# --- Test live check against an endpoint that refuses the connection ---
$CMD cert testcert check_host 127.0.0.1:1 2>/dev/null

Fail 1 "Check unreachable server" cert testcert check

# A failed check must surface in the renew-all exit status, for cron and systemd
Fail 1 "Renew-all with failing check" renew-all 30


# --- Account commands and CAA binding (RFC 8657) ---
Test "Help account" help account

# ca-reset above wiped the account, so this must register a new one and accept the ToS
printf 'YES\n' > "$TMP/yes-input"

Test "Account registers when missing" account < "$TMP/yes-input"

# The account just created is reused here, printing records without registering again
Test "Account CAA records" account

# Finalize can return valid immediately; do not poll a stale order replica.
export MOCK_TEST=finalize-valid MOCK_REQUESTS="$TMP/finalize-requests"
rm -f "$MOCK_STATE/finalized" "$MOCK_STATE/retry-zero-polled"
$CMD cert finalizecert example.com 2>/dev/null
Test "Download valid finalize response" cert finalizecert order
Check "finalize-requests" ""

# A processing finalize response supplies the delay before the next poll.
export MOCK_TEST=finalize-processing MOCK_REQUESTS="$TMP/finalize-processing-requests"
rm -f "$MOCK_STATE/finalized"
touch "$MOCK_STATE/retry-zero-polled"
$CMD cert processingcert example.com 2>/dev/null
Test "Wait for processing finalize response" cert processingcert order
Check "finalize-processing-requests" ""

Is "Remove debug log after success" ! -e _debug

# Isolate preserved logs from the failures exercised earlier in this suite.
mkdir "$TMP/debug-test"
cd "$TMP/debug-test"
Fail 1 "Preserve debug log on failure" authz-deactivate https://mock.acme/nonexistent
DEBUG=$(sed -n 's/^ERROR:.* (log: \(.*\))$/\1/p' "$TMP/$NAME.stderr")
Is "Error names the preserved debug log" -s "$DEBUG"
Is "Remove temporary debug log after failure" ! -e _debug
cp "$DEBUG" "$TMP/saved-debug"
Check "saved-debug" "" "$FILTER"

# Failed orders and their debug logs share the startup timestamp and PID.
set -- "$TMP"/invalidcert.order-*
Is "Preserve certificate order debug log" -s "$TMP/certx-${1##*.order-}.log"

# ARI must work without account configuration, even for expired certificates.
export CERTX_CONF="$TMP/ari.conf" MOCK_TEST=ari-future MOCK_REQUESTS="$TMP/ari-requests"
cat > "$CERTX_CONF" <<'EOF'
_ca = https://mock.acme/directory
cert ari1 = example.com
cert ari1 ari = mock.1
cert ari1 end = Jan 01 00:00:00 2020 GMT
cert ari2 = example.com
cert ari2 ari = mock.2
cert ari2 end = Jan 01 00:00:00 2020 GMT
EOF
cp "$CERTX_CONF" "$TMP/ari-original"
Test "ARI without an account" renew-all
Check "ari-requests" ""
Check "ari.conf" ""

# A due ARI window still requires an existing account before placing orders.
cp "$TMP/ari-original" "$CERTX_CONF"
export MOCK_TEST=ari-due
:> "$MOCK_REQUESTS"
Fail 1 "ARI renewal requires an account" renew-all
Check "ari-requests" ""

# A stored ARI start already reached must renew without a new ARI request.
MOCK_REQUESTS="$TMP/ari-stored-requests"
cp "$TMP/ari-original" "$CERTX_CONF"
printf 'cert ari1 ari_start = 2026-02-04T00:00:00Z\n' >> "$CERTX_CONF"
:> "$MOCK_REQUESTS"
Fail 1 "Stored ARI start reached" renew-all
Check "ari-stored-requests" ""

# Cache a directory without renewalInfo too, instead of fetching it per cert.
sed 's/Jan 01 00:00:00 2020 GMT/Feb 20 00:00:00 2026 GMT/' "$TMP/ari-original" > "$CERTX_CONF"
export MOCK_TEST=ari-unsupported MOCK_REQUESTS="$TMP/ari-unsupported-requests"
Test "CA without ARI" renew-all
Check "ari-unsupported-requests" ""

# A certificate may lag behind on the CDN; the download retries once after 404.
cd "$TMP"
export CERTX_CONF="$TMP/certx.conf" MOCK_TEST=cert-404 MOCK_REQUESTS=""
rm -f "$MOCK_STATE/auth-challenged" "$MOCK_STATE/finalized" "$MOCK_STATE/retry-zero-polled" "$MOCK_STATE/cert-fetched"
$CMD cert cdncert example.com 2>/dev/null

Test "Retry certificate download after 404" cert cdncert order

conf() {
	sed -n "s/^$1 = //p" "$CERTX_CONF"
}

# A new alg drops the stored key; the next order creates a key of that type and reuses it after.
export MOCK_TEST=''
$CMD cert algcert example.com 2>/dev/null
for ALG in 'p384 (384 bit)' 'rsa2048 (2048 bit, 2 primes)'; do
	BITS=${ALG#* } ALG=${ALG%% *}
	Test "Set alg $ALG" cert algcert alg "$ALG"
	Is "Key dropped on alg $ALG" -z "$(conf 'cert algcert key')"
	Test "Order alg $ALG" cert algcert order
	Is "Key type $ALG" "$(openssl pkey -in algcert.key -noout -text | head -1)" = "Private-Key: $BITS"
	KEY=$(openssl pkey -in algcert.key | cksum)
	Test "Reorder alg $ALG" cert algcert order
	Is "Key format kept on alg $ALG" "$(head -1 algcert.key)" = '-----BEGIN PRIVATE KEY-----'
	Is "Key reused on alg $ALG" "$(openssl pkey -in algcert.key | cksum)" = "$KEY"
done
KEY=$(conf 'cert algcert key')
for ALG in p999 ml-dsa-44 'p999 ' 'x p256'; do
	Fail 1 "Set invalid alg $ALG" cert algcert alg "$ALG"
	Is "Invalid alg $ALG not stored" "$(conf 'cert algcert alg')" = rsa2048
	Is "Invalid alg $ALG keeps key" "$(conf 'cert algcert key')" = "$KEY"
done

# --- ML-DSA account key ---
b64d() {
	printf "%s%$(((4-${#1}%4)%4))s" "$1" '' | tr '_ -' '/=+' | openssl base64 -d -A
}
# Print a member of a flat JSON object
member() { # [json] [name]
	printf %s "$1" | sed -n 's/.*"'"$2"'":"\{0,1\}\([^",}]*\).*/\1/p'
}
# Decode a base64url member of a JWS
part() { # [jws] [name]
	b64d "$(member "$1" "$2")"
}
# Print the new key of the last key change
new_jwk() {
	J=$(part "$(part "$(cat "$MOCK_STATE/body-key-change")" payload)" protected)
	J=${J#*\"jwk\":}
	printf %s "${J%,\"url\":*}"
}
# Verify an ML-DSA-44 JWS with the key from its JWK
verify() { # [jws] [jwk]
	PUB=$(member "$2" pub)
	{
		printf '\060\202\005\062\060\013\006\011\140\206\110\001\145\003\004\003\021\003\202\005\041\000'
		b64d "$PUB"
	} >_spki
	printf %s.%s "$(member "$1" protected)" "$(member "$1" payload)" >_msg
	part "$1" signature >_sig
	openssl pkeyutl -verify -pubin -keyform DER -inkey _spki -rawin -in _msg -sigfile _sig >/dev/null
}

Fail 1 "Account rollover invalid alg" account-rollover p384
Fail 1 "Set alg with two values" cert algcert alg p384 rsa2048
Is "Alg with two values not stored" "$(conf 'cert algcert alg')" = rsa2048
Fail 1 "Account rollover alg with space" account-rollover 'x p256'
Is "Invalid alg keeps account alg" -z "$(conf _alg)"

# The CA may hold the key of a rollover with a lost response,
# so a retry with another alg must keep that key, and must not reuse it.
export MOCK_TEST=key-change-lost
Fail 1 "Account rollover ml-dsa-44 lost" account-rollover ml-dsa-44
LOST_JWK=$(new_jwk)
Fail 1 "Account rollover p256 lost" account-rollover
Is "Lost p256 rollover uses p256 key" "$(member "$(new_jwk)" kty)" = EC
export MOCK_TEST=''
OLD_JWK=$(conf _jwk)
Test "Account rollover ml-dsa-44" account-rollover ml-dsa-44
JWK=$(conf _jwk)
OUTER=$(cat "$MOCK_STATE/body-key-change")
INNER=$(part "$OUTER" payload)
Is "Retry reuses key of lost rollover" "$JWK" = "$LOST_JWK"
Is "ML-DSA account alg stored" "$(conf _alg)" = ml-dsa-44
Is "Rollover state cleared" -z "$(grep '^_new' "$CERTX_CONF")"
Is "ML-DSA JWK members" "${JWK%%,\"pub\":*}" = '{"alg":"ML-DSA-44","kty":"AKP"'
Is "ML-DSA JWK pub size" "$(part "$JWK" pub | wc -c)" -eq 1312
Is "ML-DSA thumbprint" "$(conf _thumb)" = "$(printf %s "$JWK" | openssl sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d =)"
Is "Rollover outer signed by old key" "$(part "$OUTER" protected | sed 's/,.*//')" = '{"alg":"ES256"'
Is "Rollover inner signed by new key" "$(part "$INNER" protected)" = '{"alg":"ML-DSA-44","jwk":'"$JWK"',"url":"https://mock.acme/key-change"}'
Is "Rollover inner names old key" "$(part "$INNER" payload)" = '{"account":"https://mock.acme/acct/1","oldKey":'"$OLD_JWK"'}'
Is "Rollover inner signature verifies" "$(verify "$INNER" "$JWK" && echo ok)" = ok

Test "Request with ML-DSA key" authz-deactivate https://mock.acme/authz/1
BODY=$(cat "$MOCK_STATE/body-1")
Is "ML-DSA request uses kid" "$(part "$BODY" protected | sed 's/,"nonce".*//')" = '{"alg":"ML-DSA-44","kid":"https://mock.acme/acct/1"'
Is "ML-DSA request signature verifies" "$(verify "$BODY" "$JWK" && echo ok)" = ok

Test "Account rollover keeps ml-dsa-44" account-rollover
Is "Same alg on plain rollover" "$(member "$(conf _jwk)" kty)" = AKP
Is "Plain rollover changes key" "$(conf _jwk)" != "$JWK"
JWK=$(conf _jwk)

Test "Account rollover back to p256" account-rollover p256
OUTER=$(cat "$MOCK_STATE/body-key-change")
Is "p256 account alg stored" "$(conf _alg)" = p256
Is "p256 JWK" "$(member "$(conf _jwk)" kty)" = EC
Is "Rollover back outer signed by ML-DSA" "$(part "$OUTER" protected | sed 's/,.*//')" = '{"alg":"ML-DSA-44"'
Is "Rollover back outer signature verifies" "$(verify "$OUTER" "$JWK" && echo ok)" = ok

# --- New account with ML-DSA-44 ---
MAIN_CONF=$CERTX_CONF CERTX_CONF="$TMP/new.conf"
# A p256 key left by a failed registration must not be used
printf '%s\n' '_terms = YES' '_ca = https://acme-staging-v02.api.letsencrypt.org/directory' "_key = $(sed -n 's/^_key = //p' "$MAIN_CONF")" >"$CERTX_CONF"
Fail 1 "New account invalid alg" account p384
Test "New account ml-dsa-44" account ml-dsa-44
JWK=$(conf _jwk)
BODY=$(cat "$MOCK_STATE/body-new-acct")
Is "New account alg stored" "$(conf _alg)" = ml-dsa-44
Is "New account JWK" "${JWK%%,\"pub\":*}" = '{"alg":"ML-DSA-44","kty":"AKP"'
Is "New account request uses jwk" "$(part "$BODY" protected | sed 's/,"nonce".*//')" = '{"alg":"ML-DSA-44","jwk":'"$JWK"
Is "New account signature verifies" "$(verify "$BODY" "$JWK" && echo ok)" = ok
Test "Account same alg" account ml-dsa-44
Fail 1 "Account alg change needs rollover" account p256
Is "Account alg kept" "$(conf _alg)" = ml-dsa-44
# A stop between the writes of _key and _alg leaves an ML-DSA key with no alg
KEY=$(conf _key)
grep -v '^_alg = ' "$CERTX_CONF" >_conf && mv _conf "$CERTX_CONF"
Test "Account key without alg" account
Is "Account key kept without alg" "$(conf _key)" = "$KEY"
Test "Plain rollover takes alg from key" account-rollover
Is "Plain rollover keeps ML-DSA without alg" "$(member "$(conf _jwk)" kty)" = AKP
# A stored key that does not decode must stop the run, not be replaced
sed 's/^_key = .*/_key = AAAA/' "$CERTX_CONF" >_conf && mv _conf "$CERTX_CONF"
Fail 1 "Undecodable account key" account
Is "Undecodable account key kept" "$(conf _key)" = AAAA
CERTX_CONF=$MAIN_CONF

# A key built from CA data must not end the sed address and add a command
(set -- lib; . "$ROOT/certx.sh"; conf_has "domain example.com/w $TMP/pwned
#") 2>/dev/null
Is "Config key runs no sed command" ! -e "$TMP/pwned"

# A value from the network must not add config lines
(set -- lib; . "$ROOT/certx.sh"; conf_set x "$(printf 'a\nb = c')")
Is "Config value adds no line" -z "$(grep "^b = c" "$CERTX_CONF")"

# --- Malicious CA ---
# The new-acct and new-order mocks have extra Location headers
MAIN_CONF=$CERTX_CONF CERTX_CONF="$TMP/evil.conf"
printf '%s\n' '_terms = YES' '_ca = https://acme-staging-v02.api.letsencrypt.org/directory' >"$CERTX_CONF"
export MOCK_TEST='' MOCK_REQUESTS="$TMP/evil-requests"
Test "Account with extra Location lines" account
Is "First Location header is the account" "$(conf _kid)" = https://mock.acme/acct/1
Is "Non-https Location adds no config line" -z "$(grep '^_ca  =' "$CERTX_CONF")"
# The order URL is not stored, so only location() keeps the other lines out of requests
$CMD domain example.com http "$TMP/webroot" 2>/dev/null
$CMD cert evilcert example.com 2>/dev/null
rm -f "$MOCK_STATE/auth-challenged" "$MOCK_STATE/finalized" "$MOCK_STATE/retry-zero-polled" "$MOCK_REQUESTS"
Test "Order with extra Location lines" cert evilcert order
Is "Order requests only the first Location" -z "$(grep 'evil\|_ca' "$MOCK_REQUESTS")"
export MOCK_REQUESTS=''
CERTX_CONF=$MAIN_CONF

# Serve the mock responses with one file changed by a sed script
evil() { # [file] [sed-script]
	rm -rf "$TMP/evil" && cp -r "$ROOT/test/mock/resp" "$TMP/evil" && sed "$2" "$ROOT/test/mock/resp/$1" >"$TMP/evil/$1"
}
CERTX_CONF="$TMP/evil.conf"
evil directory 's,"keyChange":"[^"]*","keyChange":"file:///etc/passwd",'
export MOCK_RESP="$TMP/evil" MOCK_REQUESTS="$TMP/evil-requests"
Fail 1 "Reject non-https CA URL" account-rollover
Is "No request to non-https URL" -z "$(grep -v '^https://' "$MOCK_REQUESTS")"
unset MOCK_RESP
export MOCK_REQUESTS=''
CERTX_CONF=$MAIN_CONF

(set -- lib; . "$ROOT/certx.sh";CERTX_PID=$SEQ; deploy_file "/tmp/README.md" ftp://user:secret@mock.acme/x 2>/dev/null)
Is "Deploy log hides the password" -z "$(grep secret "$CERTX_LOG")"

export MOCK_REQUESTS="$TMP/ssh-requests"
touch "$MOCK_REQUESTS"
cp "$ROOT/README.md" "$TMP/README.md"
(set -- lib; . "$ROOT/certx.sh";CERTX_PID=$SEQ; deploy_file "$MOCK_REQUESTS" ssh://host/etc/x.key 2>/dev/null)
Is "ssh deploy writes with umask 077" -n "$(grep '^ssh host umask 077;' "$MOCK_REQUESTS")"
export MOCK_REQUESTS=''

Check "certx.log" ".end" "$FILTER"

