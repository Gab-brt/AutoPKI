#!/usr/bin/env bash
# demo_lifecycle.sh - Démonstration (partie C) : cycle de vie d'un certificat.
#   1. un stagiaire reçoit un certificat client  -> accès mTLS accepté, OCSP « good »
#   2. son portable est volé : révocation keyCompromise
#   3. le serveur, qui vérifie la CRL, refuse l'accès ; OCSP répond « revoked »
#   4. renouvellement du certificat web : nouvelle clé, ancien révoqué « superseded »
#   5. audit complet avec verify.sh
# Prérequis : ./pki.sh init && ./pki.sh batch
source "$(dirname "$0")/lib.sh"
DIR="$(cd "$(dirname "$0")" && pwd)"
set +e
need_ca
W="$PKI_DIR/certs/web"
[[ -f "$W/web.crt" ]] || die "lancer d'abord ./pki.sh batch"
PORT="${DEMO_PORT:-8443}"; OPORT="${DEMO_OCSP_PORT:-8889}"
trap 'kill ${SRV:-} ${OSRV:-} 2>/dev/null; pkill -P $$ 2>/dev/null' EXIT
FAIL=0
step() { echo; echo "── $* ──"; }
check() { # check <attendu OK|REFUS> <titre> <sortie>
    local got=REFUS why
    # accès réel = le serveur a répondu à la requête HTTP
    grep -q "HTTP/1.0 200" <<<"$3" && got=OK
    why=$(grep -m1 -oE "alert certificate [a-z]+|HTTP/1.0 200 ok" <<<"$3")
    [[ $got == "$1" ]] && m="✔" || { m="✘ INATTENDU"; FAIL=1; }
    printf "   %-40s %-6s %s  (%s)\n" "$2" "$got" "$m" "$why"
}
serve() {
    kill ${SRV:-} 2>/dev/null; sleep 0.3
    openssl s_server -accept "$PORT" -cert "$W/web.fullchain.crt" -key "$W/web.key" -cert_chain "$CA_CRT" -www -quiet \
        -Verify 1 -CAfile "$CHAIN" -crl_check -CRL "$CA_CRL" -verify_return_error >/dev/null 2>&1 &
    SRV=$!; sleep 0.7
}
connect() {
    # Petite requête HTTP : en TLS 1.3 le refus du serveur arrive après la poignée de main
    printf 'GET / HTTP/1.0\r\n\r\n' | timeout 5 openssl s_client -connect "127.0.0.1:$PORT" -CAfile "$ROOT_CRT" \
        -verify_hostname web.secuos.lan -cert "$1" -key "$2" -ign_eof 2>&1
}

# nettoyage d'une démo précédente
[[ -f "$PKI_DIR/certs/stagiaire/stagiaire.crt" ]] && "$DIR/revoke.sh" stagiaire cessationOfOperation >/dev/null 2>&1

OCSP_NREQ=3 "$DIR/ocsp.sh" server "$OPORT" >/dev/null 2>&1 & OSRV=$!
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/"$OPORT") 2>/dev/null && break; sleep 0.2; done   # attend le répondeur

step "1. Émission d'un certificat client pour le stagiaire"
"$DIR/issue_cert.sh" stagiaire client stagiaire.secuos.lan | grep -E "émis|serial"
S="$PKI_DIR/certs/stagiaire"
SAVE="$(mktemp -d)"; cp "$S/stagiaire.crt" "$S/stagiaire.key" "$SAVE/"   # l'attaquant garde une copie du certificat et de la clé
serve
check OK   "Accès mTLS du stagiaire"  "$(connect "$SAVE/stagiaire.crt" "$SAVE/stagiaire.key")"
echo "   OCSP :"; "$DIR/ocsp.sh" check "$SAVE/stagiaire.crt" "http://127.0.0.1:$OPORT" | grep -E "good|revoked|Reason"

step "2. Portable volé : révocation pour compromission de la clé"
"$DIR/revoke.sh" stagiaire keyCompromise 2>&1 | grep -E "révoqué|CRL publiée"

step "3. L'attaquant réessaie avec le certificat et la clé volés"
serve   # le serveur recharge la nouvelle CRL
check REFUS "Accès mTLS avec le certificat volé" "$(connect "$SAVE/stagiaire.crt" "$SAVE/stagiaire.key")"
echo "   OCSP :"; "$DIR/ocsp.sh" check "$SAVE/stagiaire.crt" "http://127.0.0.1:$OPORT" | grep -E "good|revoked|Reason"

step "4. Renouvellement du certificat du serveur web"
old=$(openssl x509 -in "$W/web.crt" -noout -serial | cut -d= -f2)
"$DIR/renew.sh" web 2>&1 | grep -E "^\[renew\]"
new=$(openssl x509 -in "$W/web.crt" -noout -serial | cut -d= -f2)
echo "   série $old  ->  $new"

step "5. Audit de la PKI"
"$DIR/verify.sh" | tail -n 8
rm -rf "$SAVE"
exit $FAIL
