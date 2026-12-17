#!/bin/sh -ef
#-
#- certx.sh - v26.11.0 - Simple ACME client for green certificates.
#-                      https://github.com/lauriro/certx.sh | https://certx.sh/MIT-LICENSE.txt
#  Install:
#    curl -O certx.sh/certx.sh
#    chmod +x certx.sh
#    ./certx.sh
#-
#- Commands:
#-   domain                                         - list configured domains
#-   domain [name] [dns|dns-persist|http] [opts]..  - configure domain validation
#-   domain [name] drop                             - remove domain configuration
#-   ip                                             - list configured IPs
#-   ip [addr] http [opts]..                        - configure IP validation
#-   ip [addr] drop                                 - remove IP configuration
#-   cert                                           - list created certificates
#-   cert [name] [domain,..] [profile]              - configure cert domains and optional CA profile (eg. shortlived)
#-   cert [name] [key_path|crt_path] [paths,..]     - deploy key and cert after order (local path/ssh/ftp/ftps)
#-   cert [name] post_hook [cmd]                    - commands to run after cert deployment
#-   cert [name] alg [p256|p384|rsa2048]            - set key algorithm for cert (default: p256)
#-   cert [name] chain [N]                          - set alternate cert positional index (1-..)
#-   cert [name] check_host [host:port] [proto]     - live server endpoint to validate
#-   cert [name] order                              - order and deploy named cert
#-   cert [name] check                              - verify live server serves the ordered cert
#-   cert [name] revoke [reason]                    - revoke certificate (reason: 0-10, default: 0)
#-   cert [name] drop                               - remove cert configuration
#-   account [p256|ml-dsa-44]                       - show account URI and CAA records, create with alg when no account
#-   account-rollover [p256|ml-dsa-44]              - change account key, optionally change alg
#-   account-deactivate                             - deactivate account
#-   authz-deactivate [url]                         - deactivate authorization
#-   ca-reset                                       - delete all CA/account configuration
#-   renew-all [days|%]                             - renew via ARI or days/% of validity (default: ARI, 20%)
#-   retry [order-file]                             - retry failed order
#-   help [topic]
#-
#- Examples:
#-   ./certx.sh domain example.com dns cloudflare YOUR-API-TOKEN
#-   ./certx.sh domain example.com dns-persist wildcard
#-   ./certx.sh cert mycert 'example.com,*.example.com'
#-   ./certx.sh cert mycert 'example.com,203.0.113.1' shortlived
#-   ./certx.sh cert mycert key_path /ssl/mycert.key,ssh://user@host/ssl/mycert.crt
#-   ./certx.sh cert mycert crt_path ftps://user:pass@host/ssl/mycert.crt
#-   ./certx.sh cert mycert post_hook 'ssh user@host systemctl reload nginx'
#-   ./certx.sh cert mycert order
#-
#account-
#account- Publish DNS CAA records (RFC 8657) to let the CA issue only for this account and validation method.
#account-  - `account-rollover` keeps the account URI, `ca-reset` creates a new one.
#account-
#ca-
#ca- CA Directory URLs:
#ca-   LetsEncrypt Test: https://acme-staging-v02.api.letsencrypt.org/directory
#ca-   LetsEncrypt Live: https://acme-v02.api.letsencrypt.org/directory
#ca-   Google Test: https://dv.acme-v02.test-api.pki.goog/directory
#ca-   Google Live: https://dv.acme-v02.api.pki.goog/directory
#ca-   ZeroSSL Live: https://acme.zerossl.com/v2/DV90
#ca-
#check-
#check- Verify live server serves the ordered cert.
#check- renew-all checks every configured check_host after renewing and exits 1 on failure.
#check-
#check- Examples:
#check-   ./certx.sh cert mycert check_host 10.0.0.5:8443             # any host and port
#check-   ./certx.sh cert mail check_host mail.example.com:587 smtp   # STARTTLS (smtp, imap, ftp, ..)
#check-
#dns-
#dns- Automated DNS validation requires executable script: ./dns-PROVIDER.sh
#dns- Script adds TXT record and outputs cleanup commands to stdout.
#dns-
#dns- Available providers: cloudflare, digitalocean, linode, zone.eu
#dns-   curl -O certx.sh/dns-PROVIDER.sh && chmod +x dns-PROVIDER.sh
#dns-
#eab-
#eab- Request External Account Binding (EAB) credentials:
#eab-    Google: gcloud publicca external-account-keys create
#eab-      - run locally or in cloud shell web https://console.cloud.google.com/welcome?cloudshell=true
#eab-    ZeroSSL: curl --data 'email=your@email.com' https://api.zerossl.com/acme/eab-credentials-email
#eab-
#domain-
#domain- Configure domain/ip validation before ordering certificates.
#domain-
#domain- Examples:
#domain-   ./certx.sh domain example.com dns manual                  # Interactive (you add TXT record)
#domain-   ./certx.sh domain example.com dns cloudflare TOKEN        # Automated via ./dns-cloudflare.sh script
#domain-   ./certx.sh domain example.com http /www                   # Creates HTTP challenge file to /www/.well-known/acme-challenge/
#domain-   ./certx.sh ip 203.0.113.1 http ssh://203.0.113.1/www      # IP identifiers only support http-01 validation
#domain-
#order-
#order- In case of error "Could not validate ARI 'replaces' field" - try second time again, 'replaces' is used once.
#order-

: "${CERTX_CONF:="./certx.conf"} ${CERTX_LOG:="./certx-$(date +%Y-%m).log"} ${CERTX_PID:=$$}"

umask 077
export LC_ALL=C UA='certx.sh/26.11.0' CERTX_CONF CERTX_LOG
NOW=$(date +%s) STAMP=$(date +%Y%m%d-%H%M%S)-$$ ARI='' DIR='' KID='' LOG=certx-$STAMP.log NONCE='' NL='
' WHO=${SUDO_USER:-${USER:-${LOGNAME:-$(id -un 2>/dev/null ||:)}}}

usage() {
	sed -n "/^#$1- \{0,1\}/s,,,p" "$0" >&2
}
log() {
	{ [ -t 2 ] || [ -n "$3$TEST_LOG" ]; } && printf '%s\n' "$3$1" >&2
	LINE="$(date +%Y-%m-%d\ %H:%M:%S) [$CERTX_PID] $WHO -- $1"
	printf '%s\n' "$LINE" | sed 's,//[^/@]*:[^/@]*@,//***@,' >>"$CERTX_LOG"
	printf '%s\n' "$LINE" >>_debug
	[ -z "$2" ] || usage "$2"
}
die() {
	log "ERROR: $1${3:+": $(tr -s '[:cntrl:] ' ' ' <"$3")"} (log: $LOG)" "$2" "$NL"
	mv _debug "$LOG"
	exit 1
}
has() {
	for cmd; do CMD=$cmd; command -v "$cmd" >/dev/null || return 1; done
}
ask() {
	printf '\n%b: ' "$1" >&2
	read -r R && [ -n "$R" ] && printf %s "$R"
}
_conf() {
	sed -n "/^$(printf %s "$1" | sed 's/[][\\/.^$*]/\\&/g')$3 *= */$2" "$CERTX_CONF"
}
conf_has() {
	_VAL=$(_conf "$1" '{s,,,p;q;}')
	[ -n "$_VAL" ]
}
conf_get() {
	conf_has "$1" && printf '%s\n' "$_VAL"
}
conf_set() {
	{ [ -z "$2" ] || printf '%s\n' "$1 = ${2%%"$NL"*}"; _conf "$1" '!p' "$3"; } | sort >"$CERTX_CONF~" &&
		mv -f "$CERTX_CONF~" "$CERTX_CONF" || die "Cannot write config: $CERTX_CONF"
}
conf_find() {
	_conf "$1" "{s,,$3\1 = ,p;}" " \([^ ]*\) $2"
}
conf_ask() {
	conf_has "$1" || conf_set "$1" "$(ask "$2")"
}
b64url() {
	openssl base64 -A | sed 's,/,_,g;s,+,-,g;s,=*$,,'
}
b64dec() {
	printf "%s%$(((4-${#1}%4)%4))s\n" "$1" '' | tr '_ -' '/=+' | openssl base64 -d -A
}
shaB64() {
	printf %s "$1" | openssl sha256 -binary | b64url
}
hexB64() {
	# shellcheck disable=SC2046 # Intentionally split
	set -- $(sed 'y/ /0/;s/../0x& /g')
	[ $# -eq 0 ] || printf %b "$(printf '\\%03o' "$@")" | b64url
}
json() { # [key] [file] [section-matcher]
	_VAL=$(tr -d '\011\n ' <"${2:-_dir}" | sed "s/{/\\${NL}{/g" | sed -En "/${3:-.}/"'{s/.*"'"$1"'":("[^"]+"|\[[^]]+\]|[[:alnum:]]*).*/\1/p;}' | sed "s/\",\"/\\${NL}/g;s/[][\"]//g")
	[ -n "$_VAL" ] && printf '%s\n' "$_VAL"
}
key_alg() { # [file]
	ALG=$(openssl pkey -in "$1" -noout -text | sed -n '1s/ *Private-Key:.*//p')
	ALG=${ALG:-ES256}
}
sign() { # [URL] [PAYLOAD] [JWK] [KEY]
	KEY=${4:-_key}
	key_alg "$KEY"
	PROT=$(printf '{"alg":"%s",%s,"url":"%s"}' "$ALG" "${3:-"$KID"}$5" "$1" | b64url)
	DATA=$(printf %s "$2" | b64url)
	printf %s.%s "$PROT" "$DATA" >_sig
	# shellcheck disable=SC2046 # Intentionally split
	if [ "$ALG" = ES256 ]; then
		SIG=$(printf %64s $(openssl sha256 -sign "$KEY" _sig | openssl asn1parse -inform der | cut -d: -f4) | hexB64)
	else
		SIG=$(openssl pkeyutl -sign -rawin -inkey "$KEY" -in _sig | b64url)
	fi
	printf '{"protected":"%s","payload":"%s","signature":"%s"}' "$PROT" "$DATA" "$SIG"
}
req() {
	case $1 in https://*) ;; *) die "Invalid URL: $1";; esac
	printf '\n>>> %s\n%s\n' "$1" "$2" >>_debug
	[ $# -lt 2 ] || [ -n "$NONCE" ] || req "$(json newNonce)" >_res || die 'Cannot get Nonce' '' _res
	RES=$(
		[ $# -lt 2 ] || set -- -H 'Content-Type: application/jose+json' -d "$(sign "$1" "$2" "$3" "$4" ',"nonce":"'"$NONCE"'"')" "$1"
		curl -sSi -A "$UA" --retry 10 --retry-connrefused "$@" 2>>_debug | sed 's/[[:space:]]*$//'
	)
	printf '<<<\n%s\n' "$RES" >>_debug
	NONCE=$(printf %s "$RES" | sed -n 's/^[Rr]eplay-[Nn]once: *//p')
	[ "$RES" != "${RES#*error:badNonce}" ] && [ $((TRY+=1)) -le 5 ] && { req "$@"; return; }
	CODE="${RES#* }500" CODE=${CODE%%"$NL"*} TRY=0
	printf '%s\n' "$RES"
	[ "${CODE%% *}" -lt 300 ]
}
# Expand compressed key from config or create a new one
expand_key() { # [conf-key] [file] [alg]
	A=${3:-p256}
	case $A in
	rsa*) set -- "$1" "$2" pkey "rsa -pkeyopt rsa_keygen_bits:${A#rsa}";;
	ml-dsa-*) set -- "$1" "$2" pkey "$A" '-provparam ml-dsa.output_formats=seed-only';;
	*) set -- "$1" "$2" ec "ec -pkeyopt ec_paramgen_curve:P-${A#p} -pkeyopt ec_param_enc:named_curve" -no_public;;
	esac
	D=$(conf_get "$1") && {
		{ b64dec "$D" | openssl ec -inform DER || b64dec "$D" | openssl pkey -inform DER; } 2>/dev/null | openssl pkey >"$2" || die "Cannot read key: $1"
	} || {
		log "Creating key '$2'"
		openssl genpkey -algorithm $4 -out "$2" 2>/dev/null || die "openssl: Invalid alg $A"
		conf_set "$1" "$(openssl "$3" -in "$2" $5 -outform DER 2>/dev/null | b64url)"
	}
}
jwk() {
	key_alg "$1"
	openssl pkey -in "$1" -pubout -outform DER 2>/dev/null >_pub
	if [ "$ALG" = ES256 ]; then
		printf '{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}' "$(tail -c64 _pub | head -c32 | b64url)" "$(tail -c32 _pub | b64url)"
	else
		printf '{"alg":"%s","kty":"AKP","pub":"%s"}' "$ALG" "$(tail -c +23 _pub | b64url)"
	fi
}
get_dir() {
	[ -z "$DIR" ] || return 0
	req "$CA" >_dir || die "Cannot get CA: $CA" '' _dir
	log "CA: $CA ($UA)"
	ARI=$(json renewalInfo ||:)
	DIR=1
}
get_kid() {
	[ -z "$KID" ] || return
	get_dir
	conf_ask _terms "CA Terms of Service: $(json termsOfService)\nAccept? (type YES)"
	expand_key _key _key "$(conf_get _alg)"
	conf_has _kid || {
		log 'Registering account'
		JWK=$(jwk _key)
		EMAIL=$(conf_get _email) && EMAIL=',"contact":["mailto:'"$EMAIL"'"]' ||:
		EAB=''
		[ "$(json externalAccountRequired)" = "true" ] && {
			log 'External Account Binding required!' eab
			EKEY=$(ask 'EAB key ID')
			EMAC=$(ask 'EAB HMAC')
			PROTECTED=$(printf '{"alg":"HS256","kid":"%s","url":"%s"}' "$EKEY" "$(json newAccount)" | b64url)
			PAYLOAD=$(printf %s "$JWK" | b64url)
			HEX=$(b64dec "$EMAC" | od -An -tx1 | tr -d ' \n')
			SIG=$(printf %s.%s "$PROTECTED" "$PAYLOAD" | openssl mac -digest sha256 -macopt "hexkey:$HEX" -binary HMAC | b64url)
			EAB=',"externalAccountBinding":{"protected":"'$PROTECTED'","payload":"'$PAYLOAD'","signature":"'$SIG'"}'
		}
		req "$(json newAccount)" '{"termsOfServiceAgreed":true'"${EMAIL}${EAB}}" '"jwk":'"$JWK" >_res || die 'Registration failed' '' _res
		conf_set _kid "$(sed -n '/^[Ll]ocation: *h/{s,,h,p;q;}' _res)"
		conf_set _jwk "$JWK"
		conf_set _thumb "$(shaB64 "$JWK")"
	}
	KID='"kid":"'$(conf_get _kid)'"'
}
alg_ok() { # [kind] [alg]
	case "$1 $2" in
	"$1 "|"$1 p256"|'account ml-dsa-44'|'cert p384'|'cert rsa'[0-9]*) ;;
	*) die "Invalid $1 alg: $2";;
	esac
}
use_kid_for() {
	log "$1"
	conf_has _kid || die 'No account'
	get_kid
}
cleanup() {
	[ -s _cleanup ] || return 0
	log 'Cleanup challenges'
	sh _cleanup || log 'Warning: Cleanup failed' '' "$NL"
	:>_cleanup
}
seconds_to() {
	T=$1 && [ -n "$T" ] && {
		[ "$T" -eq "$T" ] || T=$(($(date -d"$T" +%s || date -jf'%b %d %T %Y %Z' "$T" +%s || date -jf'%Y-%m-%dT%H:%M:%SZ' "$T" +%s || date -uD'%b %d %T %Y GMT' -d"$T" +%s || date -uD'%Y-%m-%dT%TZ' -d"$T" +%s)-NOW))
	} 2>/dev/null && printf '%s\n' "$T"
}
deploy_file() {
	for TARGET in $2; do
		log "Deploying $1 to $TARGET"
		P=${TARGET#*://}
		# shellcheck disable=SC2029 # Client-side expansion of path is intended
		case "$TARGET" in
		ssh://*)
			CLEAN=$(printf 'ssh "%s" "rm %s"' "${P%%/*}" "'/${P#*/}'")
			ssh "${P%%/*}" "umask 077;cat >'/${P#*/}'"<"$1"
			;;
		ftp://*|ftps://*)
			CLEAN=$(printf 'curl -sS "%s://%s" -Q "DELE /%s"' "${TARGET%%://*}" "${P%%/*}" "${P#*/}")
			curl -sS -T "$1" "$TARGET"
			;;
		file://*|/*)
			CLEAN="rm '$P'"
			cat "$1" >"$P"
			;;
		*) false;;
		esac 2>>_debug || die "Deploy failed: $TARGET"
		[ -z "$3" ] || printf '%s\n' "$CLEAN" >>_cleanup
	done
}
dns_query() {
	if has dig; then
		dig +short "$1" "$2" ${3:+"@$3"} | cut -d' ' -f1
	elif has host; then
		host -t "$1" "$2" ${3:+"$3"} | cut -d' ' -f$((4+($#<3)))
	fi 2>/dev/null | sed -n "/${4:-.}/p"
}
wait_dns() {
	has dig || has host || {
		log 'WARNING: dig/host not found, sleeping 120s without verification' '' "$NL"
		sleep 120
		return 0
	}
	log "Waiting for DNS propagation $2"
	SOA=$(dns_query SOA "$1")
	i=0;while [ $((i+=1)) -le 150 ]; do
		[ -n "$(dns_query TXT "$2" "$SOA" "$3")" ] && { log "  OK ($((i*2))s)"; return 0; }
		sleep 2; printf '.'
	done >&2
	die "DNS propagation timeout $2"
}
get_domain() {
	NAME=$1
	TYPE=$2 && conf_has "ip $1" && TYPE=$3 || while ! conf_has "domain $NAME"; do
		[ "$NAME" = "${NAME#*.}" ] && die "No domain/ip config for '$1'" domain
		NAME=${NAME#*.}
	done
	printf '%s\n' "$NAME"
}
check_cert() {
	HOST=$(conf_get "cert $1 check_host") && B64=$(conf_get "cert $1 b64") || return 0
	# shellcheck disable=SC2086 # Intentionally split
	set -- $HOST
	openssl s_client -connect "$1" ${2:+-starttls "$2"} </dev/null 2>/dev/null | openssl x509 >_crt 2>/dev/null ||
		die "Cannot get certificate from $1"
	SRV=$(openssl x509 -noout -serial -enddate -in _crt | tr '\n' ' ') SRV=${SRV% }
	[ "$(openssl x509 -in _crt -outform DER | b64url)" = "$B64" ] || die "Certificate mismatch on $1: $SRV"
	log "Certificate OK on $1: $SRV"
}

challenge() {
	NAME=$(json value _auth) || die 'No identifier in authorization'
	DOMAIN=$(get_domain "$NAME")
	log "Authorization $NAME: $1"
	# shellcheck disable=SC2046 # Intentionally split into positional params
	set -- $(conf_get "domain $DOMAIN" || conf_get "ip $DOMAIN")
	case "$1" in
	dns-persist)
		RR="_validation-persist.$NAME"
		VAL=$(conf_get "domain $DOMAIN persist") || {
			VAL=$(json issuer-domain-names _auth '"type":"dns-persist-01"') || die 'CA do not support dns-persist'
			VAL="${VAL%%"$NL"*};accounturi=$(conf_get _kid)${2:+";policy=wildcard"}${3:+";persistUntil=$3"}"
			printf 'Add DNS record: %s TXT="%s"\nDone? ' "$RR" "$VAL"
			read -r _
			conf_set "domain $DOMAIN persist" "$VAL"
		}
		;;
	*)
		RR="_acme-challenge.$NAME"
		TOK=$(json token _auth '"type":"'"$1"'-01"') || die 'No challenge token'
		THUMB=$(conf_get _thumb)
		VAL=$(shaB64 "$TOK.$THUMB")
		;;
	esac

	case "$1.$2" in
	dns.manual)
		printf 'Add DNS record: %s TXT="%s"\nDone? ' "$RR" "$VAL"
		read -r _
		printf "echo 'Remove DNS record: %s TXT=\"%s\"'\n" "$RR" "$VAL" >>_cleanup
		;;
	dns.*)
		[ -x "./dns-${2}.sh" ] || die "Hook $2: not executable" dns
		log "Running hook: $2"
		sh "./dns-${2}.sh" "$DOMAIN" "$RR" "$VAL" "$@" >>_cleanup || die "Hook $2 failed"
		;;
	http.*)
		[ -z "$2" ] && die "Webroot required: domain set $NAME http /var/www/html"
		printf %s "$TOK.$THUMB" >_challenge
		deploy_file "_challenge" "$2/.well-known/acme-challenge/$TOK" cleanup
		;;
	esac
	[ "$1" = http ] || wait_dns "$DOMAIN" "$RR" "${VAL%%;*}"
	req "$(json url _auth '"type":"'"$1"'-01"')" "{}" >_res || die 'Validation Trigger Fail' '' _res
}


# Usage: order [cert-name] [retry-file]
order() {
	get_kid
	FILE=$1
	BACKUP=$2
	# shellcheck disable=SC2046 # Intentionally split
	set -- $(conf_get "cert $FILE")
	[ -n "$1" ] || die "No names configured: $FILE" cert
	log "Order $FILE: $*"
	NAMES=$(IFS=,;for N in $1;do get_domain "$N" dns ip >/dev/null && printf '{"type":"%s","value":"%s"},' "$TYPE" "$N"; done)

	[ -z "$BACKUP" ] && {
		ID=$(conf_has "cert $FILE ari_replace" && conf_get "cert $FILE ari") && ID=',"replaces":"'"$ID"'"'
		conf_set "cert $FILE ari" '' '[^=]*'
		req "$(json newOrder)" '{"identifiers":['"${NAMES%?}"']'"${2:+",\"profile\":\"$2\""}${ID}"'}' >_order || die "Creating order failed: $FILE" order _order
		cp _order "${BACKUP:=$FILE.order-$STAMP}"
	}
	ORDER_URL=$(sed -n '/^[Ll]ocation: *h/{s,,h,p;q;}' _order | head -1)
	[ -n "$ORDER_URL" ] || die "No order location: $FILE"
	for AUTH in $(json authorizations _order); do
		req "$AUTH" '' >_auth || die "Order auth failed: $FILE" '' _auth
		[ "$(json status _auth | head -1)" = 'pending' ] && challenge "$AUTH"
	done

	expand_key "cert $FILE key" "$FILE.key" "$(conf_get "cert $FILE alg")"
	END=$(($(date +%s)+${ORDER_TIMEOUT:-300}))
	req "$ORDER_URL" '' >_order && while :; do
		case "$(json status _order)" in
		pending|processing)
			SLEEP=$(seconds_to "$(sed -n 's/^[Rr]etry-[Aa]fter: *//p' _order)") ||:
			SLEEP=$((SLEEP>120?120:SLEEP>0?SLEEP:2))
			[ "$(date +%s)" -lt "$END" ] || die "Order timeout: $FILE"
			sleep "$SLEEP"
			req "$ORDER_URL" '' >_order || break
			;;
		ready)
			log 'Sending CSR'
			ALT=$(IFS=,;for N in $1;do get_domain "$N" DNS IP >/dev/null && printf '%s:%s,' "$TYPE" "$N"; done)
			CSR=$(openssl req -new -sha256 -key "$FILE.key" -subj '/' -addext "subjectAltName=${ALT%,}" -outform DER | b64url)
			req "$(json finalize _order)" '{"csr":"'"$CSR"'"}' >_res || die "Order CSR failed: $FILE" '' _res
			mv _res _order
			;;
		valid)
			log "Downloading certificate: $FILE.crt"
			# Retry once, the certificate may not be on the CDN yet
			req "$(json certificate _order)" '' >_res ||
				{ sleep 5; req "$(json certificate _order)" '' >_res; } || die "Download failed: $FILE" '' _res

			# shellcheck disable=SC2046 # Intentionally split
			set -- $(sed -E '/rel="alternate"/!d;s/.*<|>.*//g' _res)
			[ $# -gt 0 ] && ALT="1-$#" && {
				log "Alternate chains available (${ALT%-1}):$(printf '\n - %s' "$@")"
				ALT=$(conf_get "cert $FILE chain") && { [ "$ALT" -ge 1 ] && [ "$ALT" -le $# ]; } 2>/dev/null && {
					shift $((ALT-1))
					log "Downloading alternate certificate $ALT: $1"
					req "$1" '' >_res || die "Alternate certificate download failed: $FILE" '' _res
				}
			}

			sed '1,/^$/d' _res >"$FILE.crt"
			conf_set "cert $FILE b64" "$(openssl x509 -in "$FILE.crt" -outform DER 2>/dev/null | b64url)"
			EXP=$(openssl x509 -noout -enddate -in "$FILE.crt" | cut -d= -f2)
			log "Expires: $EXP ($(($(seconds_to "$EXP")/86400)) days)"
			conf_set "cert $FILE end" "$EXP"
			conf_set "cert $FILE len" "$(seconds_to "$EXP")"

			AKI=$(openssl x509 -noout -ext authorityKeyIdentifier -in "$FILE.crt" 2>/dev/null | sed -n '2s/keyid://;2s/[^0-9A-Fa-f]//gp' | hexB64)
			[ -z "$AKI" ] || {
				conf_set "cert $FILE ari_replace" 1
				conf_set "cert $FILE ari" "$AKI.$(openssl x509 -noout -serial -in "$FILE.crt" | cut -d= -f2 | hexB64)"
			}

			# Deploy if configured
			for EXT in key crt; do
				TARGETS=$(conf_get "cert $FILE ${EXT}_path" | tr ',' ' ')
				[ -n "$TARGETS" ] && deploy_file "$FILE.$EXT" "$TARGETS" && rm "$FILE.$EXT"
			done

			rm "$BACKUP"
			cleanup

			HOOK=$(conf_get "cert $FILE post_hook") && {
				log 'Running post-hook'
				sh -c "$HOOK" || log 'Warning: Post-hook failed' '' "$NL"
			}
			return 0
			;;
		*) break ;;
		esac
	done
	cleanup
	die "Order failed: $FILE"
}

[ "$1" = lib ] && return 0

# Check dependencies
has cp curl cut date head mv od openssl sed sort tail tr || die "Missing command: $CMD"

# Touch config file if not writable
[ -w "$CERTX_CONF" ] || :>"$CERTX_CONF" || die "Cannot create config: $CERTX_CONF"
:>_cleanup
trap 'cleanup; rm -f _dir _auth _challenge _crt _key _pub _order _cleanup _newkey _res _sig _debug; exit' EXIT INT TERM

CA=$(conf_get _ca) || {
	log 'No CA configured' ca
	CA=$(ask 'CA directory URL') && conf_set _ca "$CA"
	conf_ask _email 'Account email (optional)'
}

case "$1.$3" in
cert.order|cert.renew)
	order "$2"
	;;
cert.alg|cert.chain|cert.check_host|cert.end|cert.key_path|cert.crt_path|cert.post_hook)
	K="$1 $2 $3"
	shift 3
	[ "${K##* }" != alg ] || {
		alg_ok cert "$*"
		conf_set "${K% *} key" ''
	}
	conf_set "$K" "$*"
	;;
cert.check)
	conf_has "cert $2 check_host" || die "No check_host" check
	conf_has "cert $2 b64" || die "Cert not ordered" check
	check_cert "$2"
	;;
cert.revoke)
	B64=$(conf_get "cert $2 b64") || die "No cert $2 in base64 format"
	[ -z "$4" ] || { [ "$4" -ge 0 ] && [ "$4" -le 10 ]; } 2>/dev/null || die 'Reason must be numeric 0-10'
	use_kid_for "Revoking certificate $2"
	URL=$(json revokeCert) || die 'No revokeCert URL'
	req "$URL" '{"certificate":"'"$B64"'","reason":'"${4:-0}"'}'>_res || die 'Revoke failed' '' _res
	log 'Revoke DONE'
	;;
domain.drop|cert.drop|ip.drop)
	log "Deleting $1: $2"
	conf_set "$1 $2" '' '\( [^=]*\)\{0,1\}'
	;;
ca-reset.)
	log 'Deleting all CA configuration'
	conf_set "_" '' '[^=]*'
	;;
cert.?*|domain.dns|domain.http|domain.dns-persist|ip.http)
	[ "$1" != cert ] || (IFS=,;for N in $3; do get_domain "$N"; done >/dev/null)
	K="$1 $2"
	shift 2
	[ "$1" != dns ] || [ "$2" = manual ] || [ -x "./dns-${2}.sh" ] || die 'No executable DNS validation hook!' dns
	conf_set "$K" "$*"
	;;
cert.|domain.|ip.)
	printf 'List of %ss:\n' "$1"
	conf_find "$1" '' '  '
	;;
account.)
	alg_ok account "$2"
	[ -z "$2" ] || [ "$2" = "$(conf_get _alg || echo p256)" ] || {
		conf_has _kid && die "Account exists, change key with: account-rollover $2"
		# A key left by a failed registration has the old alg
		conf_set _key ''
		conf_set _alg "$2"
	}
	get_kid
	ACCT=$(conf_get _kid)
	CAA=$(json caaIdentities) && CAA=${CAA%%"$NL"*} || CAA='CA-DOMAIN'
	printf 'Account URI: %s\n\nCAA records to bind issuance to this account:\n' "$ACCT"
	(IFS=$NL;for D in $(conf_find domain ''); do
		M=${D#*= }
		printf '  %s CAA 0 issue "%s;accounturi=%s;validationmethods=%s-01"\n' "${D%% =*}" "$CAA" "$ACCT" "${M%% *}"
	done)
	;;
account-rollover.)
	alg_ok account "$2"
	use_kid_for 'Rolling over account key'
	key_alg _key
	NEW=${2:-$(printf %s "${ALG#ES256}" | tr '[:upper:]' '[:lower:]')}
	K=_newkey${NEW#p256}
	expand_key "$K" _newkey "$NEW"
	JWK=$(jwk _newkey)
	URL=$(json keyChange) || die 'No keyChange URL'

	req "$URL" "$(sign "$URL" '{"account":"'"$(conf_get _kid)"'","oldKey":'"$(conf_get _jwk)"'}' '"jwk":'"$JWK" _newkey)">_res || die 'Key rollover failed' '' _res

	conf_set _key "$(conf_get "$K")"
	conf_set _jwk "$JWK"
	conf_set _thumb "$(shaB64 "$JWK")"
	conf_set _new '' '[^=]*'
	conf_set _alg "$NEW"

	log 'Account key rollover completed'
	;;
account-deactivate.)
	use_kid_for 'Deactivating account'
	req "$(conf_get _kid)" '{"status":"deactivated"}'>_res || die 'Account deactivation failed' '' _res
	for K in kid key jwk thumb; do conf_set "_$K" ''; done
	log 'Account deactivated successfully'
	;;
authz-deactivate.)
	[ -z "$2" ] && die 'Authorization URL required'
	use_kid_for "Deactivating authorization: $2"
	req "$2" '{"status":"deactivated"}' >_res || die 'Authorization deactivation failed' '' _res
	log "Authorization status: $(json status _res)"
	;;
renew-all.)
	IFS=$NL R=${2:-20%} RC=0 RENEW='' SKIP=''
	for C in $(conf_find cert end); do
		END=${C##*= } NAME=${C%% =*}
		case $R in *%) LEN=$(conf_get "cert $NAME len") && DUE=$((LEN*${R%\%}/100)) || DUE=86400;; *) DUE=$((R*86400));; esac
		[ -z "$2" ] && ID=$(conf_get "cert $NAME ari") && get_dir && [ -n "$ARI" ] && {
			# Stored ARI start reached - renew
			WIN=$(seconds_to "$(conf_get "cert $NAME ari_start")") && [ "$WIN" -le 0 ] || {
				RA=$(conf_get "cert $NAME ari_retry") && [ "$RA" -gt "$NOW" ] || {
					req "$ARI/$ID" >_res && START=$(json start _res) && conf_set "cert $NAME ari_start" "$START" && WIN=$START
					RA=$(seconds_to "$(sed -n 's/^[Rr]etry-[Aa]fter: *//p' _res)") && [ "${RA:-0}" -gt 0 ] && conf_set "cert $NAME ari_retry" "$((RA+NOW))"
				}
			}
			# Fall back to days/% renewal when ARI window is unknown
			[ -z "$WIN" ] || { DUE=0; END=$WIN; }
		}
		LEFT=$(seconds_to "${END:-$DUE}") || continue
		[ "$LEFT" -lt "$DUE" ] && RENEW="$RENEW $NAME" || SKIP="$SKIP, $NAME $((LEFT/86400)) days"
	done 2>/dev/null
	unset IFS
	[ -z "$RENEW" ] && log "Nothing to renew${SKIP:+: ${SKIP#, }}" || {
		use_kid_for "Renewing:$RENEW"
		for CERT in $RENEW; do NONCE=$(order "$CERT" >&3 && printf %s "$NONCE") || RC=1; done 3>&1
		sleep 5
	}
	IFS=$NL
	for C in $(conf_find cert check_host); do (unset IFS; check_cert "${C%% =*}" ) || RC=1; done
	exit "$RC"
	;;
retry.)
	[ -f "$2" ] && CERT=${2%.*} && conf_has "cert $CERT" || die "Invalid order: $2"
	cp "$2" _order && order "$CERT" "$2"
	;;
*)
	[ $# -gt 0 ] && [ "$1" != help ] && die 'Invalid command!' "-*"
	usage "${2}"
	;;
esac

# <link rel="icon" type="image/svg+xml" href="/favicon.svg"><link href="prism.css" rel="stylesheet"><script src="prism.js"></script>
# <script defer src='https://static.cloudflareinsights.com/beacon.min.js' data-cf-beacon='{"token": "37416beff4f94535b73c513688552327"}'></script>
