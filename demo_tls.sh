#!/usr/bin/env bash
# demo_tls.sh - Démonstration (partie B) : un serveur TLS openssl utilise les
# certificats de la PKI ; on montre ce qui est accepté et refusé.
#   1. connexion HTTPS légitime            -> acceptée
#   2. mauvais nom d'hôte (MITM simulé)     -> refusée
#   3. faux certificat auto-signé (MITM)    -> refusé
#   4. mTLS avec certificat client valide   -> accepté
#   5. mTLS sans certificat client          -> refusé
# Prérequis : ./pki.sh init && ./pki.sh batch   (certificats web et admin-alice)
source "$(dirname "$0")/lib.sh"
set +e
need_ca
W="$PKI_DIR/certs/web"; C="$PKI_DIR/certs/admin-alice"
[[ -f "$W/web.crt" && -f "$C/admin-alice.crt" ]] || die "lancer d'abord ./pki.sh batch"
PORT="${DEMO_PORT:-8443}"
TMP="$(mktemp -d)"
trap 'kill ${SRV:-} 2>/dev/null; rm -rf "$TMP"' EXIT

serve() {   # serve <cert> <key> [options]
    kill ${SRV:-} 2>/dev/null; sleep 0.3
    openssl s_server -accept "$PORT" -cert "$1" -key "$2" ${CHAIN_OPT[@]+"${CHAIN_OPT[@]}"} -www -quiet "${@:3}" >/dev/null 2>&1 &
    SRV=$!; sleep 0.7
}
client() {  # client <nom attendu> [options]  -- le client fait confiance à la racine seule
    echo | timeout 5 openssl s_client -connect "127.0.0.1:$PORT" \
        -CAfile "$ROOT_CRT" -verify_hostname "$1" -verify_return_error "${@:2}" 2>&1
}
result() {  # result <titre> <attendu: OK|REFUS> <sortie>
    local got reason mark
    if grep -q "Verify return code: 0 (ok)" <<<"$3" && ! grep -qi "alert" <<<"$3"; then got=OK; else got=REFUS; fi
    reason=$(grep -m1 -oE "Verification error: .*|Verify return code: [0-9]+ \([^)]*\)" <<<"$3")
    grep -q "alert certificate required" <<<"$3" && reason="serveur : alert certificate required"
    [[ $got == "$2" ]] && mark="✔" || { mark="✘ INATTENDU"; FAIL=1; }
    printf "%-48s %-6s %s  (%s)\n" "$1" "$got" "$mark" "$reason"
}
FAIL=0

echo "== Serveur web.secuos.lan avec le certificat de la PKI =="
CHAIN_OPT=(-cert_chain "$CA_CRT")
serve "$W/web.fullchain.crt" "$W/web.key"
result "1. Client légitime -> web.secuos.lan"        OK    "$(client web.secuos.lan)"
result "2. Client attend banque.fr (mauvais nom)"   REFUS "$(client banque.fr)"

echo "== Attaquant : certificat auto-signé pour web.secuos.lan =="
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$TMP/fake.key" -out "$TMP/fake.crt" -days 30 \
    -subj "/CN=web.secuos.lan" -addext "subjectAltName=DNS:web.secuos.lan" 2>/dev/null
CHAIN_OPT=()
serve "$TMP/fake.crt" "$TMP/fake.key"
result "3. Faux certificat (hors PKI)"              REFUS "$(client web.secuos.lan)"

echo "== Serveur en authentification mutuelle (mTLS) =="
CHAIN_OPT=(-cert_chain "$CA_CRT")
serve "$W/web.fullchain.crt" "$W/web.key" -Verify 1 -CAfile "$CHAIN" -verify_return_error
result "4. Client avec certificat admin-alice"      OK    "$(client web.secuos.lan -cert "$C/admin-alice.crt" -key "$C/admin-alice.key")"
result "5. Client sans certificat"                  REFUS "$(client web.secuos.lan)"
exit $FAIL
