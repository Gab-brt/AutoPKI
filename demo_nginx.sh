#!/usr/bin/env bash
# demo_nginx.sh - Démonstration nginx : HTTPS + mTLS + révocation (CRL).
#
# À lancer en administrateur, depuis le dossier du projet (à côté de pki.sh) :
#     sudo bash demo_nginx.sh
# Prérequis : la PKI existe (./pki.sh init && ./pki.sh batch) ; nginx, curl, openssl installés.
# Résultats attendus : 200, 403, 200, 200, puis 400 après révocation de admin-alice.
# Le script modifie /etc/ssl/secuos, /etc/nginx/sites-available/secuos et /etc/hosts (lab uniquement).
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"
export PKI_DIR="${PKI_DIR:-$DIR/pki}"
[[ $EUID -eq 0 ]] || { echo "Lancer avec sudo : sudo bash demo_nginx.sh" >&2; exit 1; }
command -v nginx >/dev/null || { echo "nginx absent : sudo apt install nginx curl openssl" >&2; exit 1; }
[[ -d "$PKI_DIR/ca" ]] || { echo "PKI absente : ./pki.sh init && ./pki.sh batch" >&2; exit 1; }

SSL=/etc/ssl/secuos
HOST=web.secuos.lan
CURL=(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' --resolve "$HOST:443:127.0.0.1" --cacert "$PKI_DIR/root/root.crt")
FAIL=0
# L'exécution par sudo ne doit pas laisser de fichiers root dans le projet
OWNER="$(stat -c %U "$DIR")"

echo "== 0. Préparation de la PKI =="
[[ -f "$PKI_DIR/certs/admin-alice/admin-alice.crt" ]] || ./pki.sh issue admin-alice client alice.secuos.lan >/dev/null
./pki.sh crl                       # la CRL n'est valable que 7 jours : toujours la régénérer
TMP="$(mktemp -d)"
cp "$PKI_DIR"/certs/admin-alice/admin-alice.{crt,key} "$TMP/"   # copie : la révocation archive le dossier
chmod 600 "$TMP/admin-alice.key"

echo; echo "== 1. Installation des fichiers dans $SSL =="
mkdir -p "$SSL"
install -m 644 "$PKI_DIR/certs/web/web.fullchain.crt" "$SSL/"
install -m 600 -o root "$PKI_DIR/certs/web/web.key"   "$SSL/"
install -m 644 "$PKI_DIR/ca/chain.crt"                "$SSL/"
install -m 644 "$PKI_DIR/crl/all.crl"                 "$SSL/"
ls -l "$SSL"

echo; echo "== 2. Configuration nginx =="
install -m 644 "$DIR/nginx-secuos.conf" /etc/nginx/sites-available/secuos
ln -sf /etc/nginx/sites-available/secuos /etc/nginx/sites-enabled/secuos
rm -f /etc/nginx/sites-enabled/default
grep -q "$HOST" /etc/hosts || echo "127.0.0.1 $HOST" >> /etc/hosts
nginx -v 2>&1
nginx -t || exit 1
reload_nginx() { systemctl reload nginx 2>/dev/null || nginx -s reload 2>/dev/null || nginx; sleep 1; }
reload_nginx

check() {   # check <description> <attendu> <obtenu>
    local ok="✔"; [[ "$2" == "$3" ]] || { ok="✘"; FAIL=1; }
    printf '%-55s attendu %s  obtenu %s  %s\n' "$1" "$2" "$3" "$ok"
}

echo; echo "== 3. Tests (curl sans -k, vérification avec la racine de la PKI) =="
check "1. GET /  (sans certificat client)"              200 "$("${CURL[@]}" https://$HOST/)"
check "2. GET /admin sans certificat client"            403 "$("${CURL[@]}" https://$HOST/admin)"
check "3. GET /admin avec certificat admin-alice"       200 "$("${CURL[@]}" --cert "$TMP/admin-alice.crt" --key "$TMP/admin-alice.key" https://$HOST/admin)"
check "4. GET /admin avec admin-alice, TLS 1.2 forcé"   200 "$("${CURL[@]}" --tls-max 1.2 --cert "$TMP/admin-alice.crt" --key "$TMP/admin-alice.key" https://$HOST/admin)"

echo; echo "== 4. Révocation de admin-alice =="
./pki.sh revoke admin-alice keyCompromise 2>&1 | sed 's/^/   /'
install -m 644 "$PKI_DIR/crl/all.crl" "$SSL/"
nginx -t && reload_nginx
check "5. GET /admin avec admin-alice REVOQUE"          400 "$("${CURL[@]}" --cert "$TMP/admin-alice.crt" --key "$TMP/admin-alice.key" https://$HOST/admin)"

echo; echo "== 5. Contrôles complémentaires =="
echo "HTTP port 80 : $(curl --noproxy '*' -s -o /dev/null -w '%{http_code} -> %{redirect_url}' --resolve "$HOST:80:127.0.0.1" http://$HOST/) (redirigé vers HTTPS)"
if openssl s_client -connect 127.0.0.1:443 -servername $HOST -tls1_1 </dev/null >/dev/null 2>&1; then
    echo "TLS 1.1 : ACCEPTÉ ✘"; FAIL=1
else echo "TLS 1.1 : refusé ✔ (TLS 1.2 minimum)"; fi
echo "Chaîne présentée par le serveur :"
openssl s_client -connect 127.0.0.1:443 -servername $HOST -CAfile "$PKI_DIR/root/root.crt" -showcerts </dev/null 2>/dev/null \
    | grep -E "^ *[0-9] s:|Verify return code|New, TLS" | sed 's/^/    /'

# Nettoyage : copie temporaire de la clé client, propriété du projet rendue à l'utilisateur
shred -u "$TMP/admin-alice.key" 2>/dev/null; rm -rf "$TMP"
[[ "$OWNER" != root ]] && chown -R "$OWNER": "$PKI_DIR" 2>/dev/null
echo
echo "NB : admin-alice est maintenant révoqué. Pour refaire la démo, relancer ce script : il en émet un nouveau."
if [[ $FAIL -eq 0 ]]; then echo "RÉSULTAT : tous les tests sont conformes ✔"; else echo "RÉSULTAT : au moins un test est en échec ✘"; exit 1; fi
