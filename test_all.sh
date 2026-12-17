#!/usr/bin/env bash
# test_all.sh - Suite de tests automatiques de la PKI.
# Travaille dans une PKI temporaire (jamais dans ./pki) et affiche un bilan.
# Code de sortie 0 si tous les tests passent.
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
export PKI_DIR; PKI_DIR="$(mktemp -d)/pki"
export DEMO_PORT=18443 DEMO_OCSP_PORT=18889
export LC_ALL="${LC_ALL:-C.UTF-8}"
trap 'pkill -f "ocsp.sh server 1889" 2>/dev/null; rm -rf "$(dirname "$PKI_DIR")"' EXIT

pass=0; fail=0
t() {  # t "description" commande...   -> le test passe si la commande réussit
    local d="$1"; shift
    if "$@" >/dev/null 2>&1; then printf "  ✔ %s\n" "$d"; pass=$((pass+1))
    else printf "  ✘ %s\n" "$d"; fail=$((fail+1)); fi
}
nt() { local d="$1"; shift; t "$d" bash -c '! "$@"' _ "$@"; }   # doit échouer
perm() { [[ "$(stat -c %a "$1")" == "$2" ]]; }
has() { grep -q -- "$2" <<<"$(eval "$1" 2>&1)"; }
R="$PKI_DIR/root"; C="$PKI_DIR/ca"

echo "== Partie A : création de la PKI =="
t  "init_ca.sh crée la PKI"                          "$DIR/init_ca.sh"
nt "init_ca.sh refuse d'écraser une PKI existante"  "$DIR/init_ca.sh"
t  "la racine est auto-signée et CA:TRUE"            has "openssl x509 -in $R/root.crt -noout -ext basicConstraints" "CA:TRUE"
t  "l'intermédiaire est signée par la racine"        openssl verify -CAfile "$R/root.crt" "$C/ca.crt"
t  "l'intermédiaire a pathlen:0"                     has "openssl x509 -in $C/ca.crt -noout -ext basicConstraints" "pathlen:0"
t  "l'intermédiaire a des nameConstraints"           has "openssl x509 -in $C/ca.crt -noout -ext nameConstraints" "DNS:secuos.lan"
t  "clé racine en ECDSA P-384"                       has "openssl x509 -in $R/root.crt -noout -text" "NIST CURVE: P-384"
t  "clé racine chiffrée (AES)"                       grep -q "ENCRYPTED PRIVATE KEY" "$R/root.key"
t  "clé racine en droits 600"                        perm "$R/root.key" 600
t  "clé intermédiaire en droits 600"                 perm "$C/ca.key" 600
t  "CRL racine et intermédiaire publiées"            test -s "$PKI_DIR/crl/root.crl" -a -s "$PKI_DIR/crl/ca.crl"

echo "== Partie B : émission =="
t  "émission d'un certificat serveur"                "$DIR/issue_cert.sh" web server web.secuos.lan www.secuos.lan 192.168.56.10
W="$PKI_DIR/certs/web"
t  "clé du serveur en droits 600"                    perm "$W/web.key" 600
t  "chaîne valide jusqu'à la racine"                 openssl verify -CAfile "$R/root.crt" -untrusted "$C/ca.crt" -purpose sslserver "$W/web.crt"
t  "certificat serveur : CA:FALSE"                   has "openssl x509 -in $W/web.crt -noout -ext basicConstraints" "CA:FALSE"
t  "certificat serveur : EKU serverAuth uniquement"  bash -c "openssl x509 -in $W/web.crt -noout -ext extendedKeyUsage | grep -q 'Server Auth' && ! openssl x509 -in $W/web.crt -noout -ext extendedKeyUsage | grep -q 'Client Auth'"
t  "SAN DNS et IP présents"                          has "openssl x509 -in $W/web.crt -noout -ext subjectAltName" "IP Address:192.168.56.10"
t  "URL OCSP et CRL présentes"                       has "openssl x509 -in $W/web.crt -noout -ext authorityInfoAccess,crlDistributionPoints" "pki.secuos.lan/ca.crl"
validity() { echo $(( ( $(date -d "$(openssl x509 -in "$1" -noout -enddate | cut -d= -f2)" +%s) - $(date -d "$(openssl x509 -in "$1" -noout -startdate | cut -d= -f2)" +%s) ) / 86400 )); }
t  "validité par défaut = 199 jours"                 test "$(validity "$W/web.crt")" -eq 199
nt "refus d'écraser sans -f"                         "$DIR/issue_cert.sh" web server web.secuos.lan
nt "refus d'un nom avec injection"                   "$DIR/issue_cert.sh" 'x;rm -rf /' server
nt "refus d'un nom avec /"                           "$DIR/issue_cert.sh" '../../etc' server
nt "refus d'un type inconnu"                         "$DIR/issue_cert.sh" x admin
nt "refus d'un SAN hors domaine (www.google.com)"    "$DIR/issue_cert.sh" evil server www.google.com
nt "refus d'une IP hors réseau (8.8.8.8)"            "$DIR/issue_cert.sh" evil server 8.8.8.8
nt "refus d'une durée > 397 jours"                   "$DIR/issue_cert.sh" -d 500 x server
t  "certificat client : EKU clientAuth"              bash -c "'$DIR/issue_cert.sh' alice client >/dev/null && openssl x509 -in $PKI_DIR/certs/alice/alice.crt -noout -ext extendedKeyUsage | grep -q 'Client Auth'"
t  "option RSA 3072"                                 bash -c "KEY_ALGO=rsa '$DIR/issue_cert.sh' rsa server >/dev/null && openssl x509 -in $PKI_DIR/certs/rsa/rsa.crt -noout -text | grep -q '3072 bit'"
t  "émission en lot (services.conf)"                 "$DIR/batch_issue.sh" "$DIR/services.conf"
t  "émission en lot relançable (rien à refaire)"     has "'$DIR/batch_issue.sh' '$DIR/services.conf'" "0 émis, 4 déjà présents"

echo "== Sécurité de la CA (contournement des scripts) =="
TMP="$(dirname "$PKI_DIR")/t"; mkdir -p "$TMP"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$TMP/e.key" \
    -subj "/CN=evil" -addext "basicConstraints=critical,CA:TRUE" -out "$TMP/e.csr" 2>/dev/null
printf '[e]\nsubjectAltName=DNS:www.google.com\nbasicConstraints=CA:FALSE\n' > "$TMP/e.ext"
openssl ca -batch -config "$PKI_DIR/openssl.cnf" -passin "file:$C/ca.pass" -extfile "$TMP/e.ext" -extensions e \
    -in "$TMP/e.csr" -out "$TMP/e.crt" >/dev/null 2>&1
t  "une CSR qui réclame CA:TRUE n'obtient pas CA:TRUE" bash -c "! openssl x509 -in $TMP/e.crt -noout -text | grep -q 'CA:TRUE'"
t  "certificat google.com signé à la main : rejeté (nameConstraints)" \
   has "openssl verify -CAfile $R/root.crt -untrusted $C/ca.crt $TMP/e.crt" "permitted subtree violation"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$TMP/s.key" -subj "/CN=sub" -out "$TMP/s.csr" 2>/dev/null
printf '[s]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=keyCertSign\n' > "$TMP/s.ext"
openssl ca -batch -config "$PKI_DIR/openssl.cnf" -passin "file:$C/ca.pass" -extfile "$TMP/s.ext" -extensions s \
    -in "$TMP/s.csr" -out "$TMP/s.crt" >/dev/null 2>&1
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$TMP/l.key" -subj "/CN=x" -out "$TMP/l.csr" 2>/dev/null
printf '[l]\nsubjectAltName=DNS:x.secuos.lan\n' > "$TMP/l.ext"
openssl x509 -req -in "$TMP/l.csr" -CA "$TMP/s.crt" -CAkey "$TMP/s.key" -set_serial 1 -days 10 \
    -extfile "$TMP/l.ext" -extensions l -out "$TMP/l.crt" 2>/dev/null
t  "sous-CA créée sous l'intermédiaire : rejetée (pathlen:0)" \
   bash -c "cat $C/ca.crt $TMP/s.crt > $TMP/u.pem; openssl verify -CAfile $R/root.crt -untrusted $TMP/u.pem $TMP/l.crt 2>&1 | grep -q 'path length'"

echo "== Partie C : révocation, OCSP, renouvellement, audit =="
t  "verify.sh : PKI saine"                           "$DIR/verify.sh"
cp "$PKI_DIR/certs/alice/alice.crt" "$TMP/alice.crt"
t  "révocation (keyCompromise)"                      "$DIR/revoke.sh" alice keyCompromise
t  "le certificat révoqué est archivé"               bash -c "ls -d $PKI_DIR/archive/alice-* >/dev/null"
t  "la CRL contient le certificat révoqué"           has "openssl crl -in $PKI_DIR/crl/ca.crl -noout -text" "Key Compromise"
CRLS="$TMP/all.crl"; cat "$PKI_DIR/crl/root.crl" "$PKI_DIR/crl/ca.crl" > "$CRLS"
t  "openssl verify avec CRL : « certificate revoked »" \
   has "openssl verify -crl_check_all -CRLfile $CRLS -CAfile $R/root.crt -untrusted $C/ca.crt $TMP/alice.crt" "certificate revoked"
nt "double révocation refusée"                       "$DIR/revoke.sh" -c "$TMP/alice.crt"
t  "le nom révoqué peut être réutilisé"              "$DIR/issue_cert.sh" alice client
(OCSP_NREQ=3 "$DIR/ocsp.sh" server 18890 >/dev/null 2>&1 &)
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/18890) 2>/dev/null && break; sleep 0.2; done   # attend le répondeur
t  "OCSP : certificat valide -> good"                "$DIR/ocsp.sh" check web http://127.0.0.1:18890
t  "OCSP : certificat révoqué -> revoked"            has "'$DIR/ocsp.sh' check $TMP/alice.crt http://127.0.0.1:18890" "revoked"
old=$(openssl x509 -in "$W/web.crt" -noout -serial)
t  "renouvellement de web"                           "$DIR/renew.sh" web
t  "nouveau numéro de série après renouvellement"    bash -c "[[ \"$old\" != \"\$(openssl x509 -in $W/web.crt -noout -serial)\" ]]"
t  "ancien certificat révoqué « superseded »"        has "openssl crl -in $PKI_DIR/crl/ca.crl -noout -text" "Superseded"
t  "SAN conservés au renouvellement"                 has "openssl x509 -in $W/web.crt -noout -ext subjectAltName" "IP Address:192.168.56.10"
t  "renouvellement auto des certificats qui expirent" bash -c "'$DIR/issue_cert.sh' -d 10 court server >/dev/null && '$DIR/renew.sh' -e 30 | grep -q '1 certificat'"
chmod 644 "$PKI_DIR/certs/ldap/ldap.key"
nt "verify.sh détecte une clé en droits 644"         "$DIR/verify.sh"
chmod 600 "$PKI_DIR/certs/ldap/ldap.key"
t  "verify.sh : PKI saine après correction"          "$DIR/verify.sh"

echo "== Démonstrations =="
t  "demo_tls.sh : 5 scénarios conformes"             "$DIR/demo_tls.sh"
t  "demo_lifecycle.sh : cycle de vie conforme"       "$DIR/demo_lifecycle.sh"

echo
echo "Bilan : $pass test(s) réussi(s), $fail échec(s)"
(( fail == 0 ))
