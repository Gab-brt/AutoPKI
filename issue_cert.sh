#!/usr/bin/env bash
# issue_cert.sh - Émission automatique d'un certificat serveur, client ou OCSP
# signé par la CA intermédiaire de la PKI.
#
# Usage : issue_cert.sh [-f] [-d jours] <nom> <server|client|ocsp> [SAN ...]
#   nom    : identifiant du service (lettres, chiffres, . - _)
#   type   : server -> EKU serverAuth   (nginx, LDAP, mail...)
#            client -> EKU clientAuth   (authentification mutuelle mTLS)
#            ocsp   -> EKU OCSPSigning  (répondeur OCSP, voir ocsp.sh)
#   SAN    : noms DNS ou adresses IPv4 (détection automatique), tous dans le
#            domaine et le réseau de la PKI (pki.env). Sans SAN : <nom>.<domaine>
#   -f     : écrase un certificat existant
#   -d N   : durée de validité en jours (défaut 199, max 397)
#
# Variables : PKI_DIR (défaut ./pki), CA_PASS_FILE, KEY_ALGO=ec|rsa (défaut ec)
#
# Sortie dans $PKI_DIR/certs/<nom>/ :
#   <nom>.key  clé privée (600)     <nom>.crt  certificat
#   <nom>.csr  demande              <nom>.fullchain.crt  certificat + intermédiaire
source "$(dirname "$0")/lib.sh"

KEY_ALGO="${KEY_ALGO:-ec}"
DAYS=199
FORCE=0

usage() { sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }

while getopts ":fd:h" opt; do
    case "$opt" in
        f) FORCE=1 ;;
        d) DAYS="$OPTARG" ;;
        *) usage ;;
    esac
done
shift $((OPTIND - 1))
[[ $# -ge 2 ]] || usage
NAME="$1"; TYPE="$2"; shift 2

# ---- Validation des entrées (pas d'injection dans -subj ni dans les chemins) ----
valid_name "$NAME" || die "nom invalide '$NAME' (lettres, chiffres, . - _ uniquement)"
[[ "$TYPE" =~ ^(server|client|ocsp)$ ]] || die "type invalide '$TYPE' (server, client ou ocsp)"
[[ "$DAYS" =~ ^[0-9]+$ && "$DAYS" -ge 1 && "$DAYS" -le 397 ]] \
    || die "durée invalide '$DAYS' (1 à 397 jours)"
need_ca
ca_passin

# ---- Liste SAN, contrôlée contre le domaine et le réseau de la PKI ----
[[ $# -eq 0 ]] && set -- "$NAME.$PKI_DOMAIN"
SAN=""
for s in "$@"; do
    if [[ "$s" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        ip_in_net "$s" "$PKI_NET" || die "IP '$s' hors du réseau autorisé $PKI_NET"
        entry="IP:$s"
    elif [[ "$s" =~ ^(\*\.)?[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$ ]]; then
        s="${s,,}"
        [[ "$s" == "$PKI_DOMAIN" || "$s" == *".$PKI_DOMAIN" ]] \
            || die "nom '$s' hors du domaine autorisé $PKI_DOMAIN"
        [[ "$s" == \** ]] && warn "wildcard '$s' : un seul certificat pour tous les sous-domaines"
        entry="DNS:$s"
    else
        die "SAN invalide '$s'"
    fi
    SAN+="${SAN:+,}$entry"
done

OUT="$PKI_DIR/certs/$NAME"
if [[ -e "$OUT/$NAME.crt" && $FORCE -eq 0 ]]; then
    die "$OUT/$NAME.crt existe déjà (-f pour écraser, ou renew.sh pour renouveler)"
fi
mkdir -p "$OUT"

# ---- 1. Clé privée ----
case "$KEY_ALGO" in
    ec)  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$OUT/$NAME.key" ;;
    rsa) openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$OUT/$NAME.key" ;;
    *)   die "KEY_ALGO inconnu '$KEY_ALGO' (ec ou rsa)" ;;
esac
chmod 600 "$OUT/$NAME.key"
info "clé $KEY_ALGO générée : $OUT/$NAME.key"

# ---- 2. Demande de certificat (CSR) ----
openssl req -new -key "$OUT/$NAME.key" -out "$OUT/$NAME.csr" \
    -subj "/C=FR/O=Projet SecuOS/OU=$TYPE/CN=$NAME"

# ---- 3. Extensions imposées par la CA ----
EXT="$(mktemp)"
trap 'rm -f "$EXT"' EXIT
KU="digitalSignature"
case "$TYPE" in
    server) EKU="serverAuth"; [[ "$KEY_ALGO" == rsa ]] && KU="digitalSignature, keyEncipherment" ;;
    client) EKU="clientAuth" ;;
    ocsp)   EKU="OCSPSigning" ;;
esac
{
    echo "[ ext ]"
    echo "basicConstraints       = critical, CA:FALSE"
    echo "keyUsage               = critical, $KU"
    echo "extendedKeyUsage       = $EKU"
    echo "subjectAltName         = $SAN"
    echo "subjectKeyIdentifier   = hash"
    echo "authorityKeyIdentifier = keyid:always"
    # où trouver l'état de révocation (sauf pour le certificat du répondeur lui-même)
    if [[ "$TYPE" != ocsp ]]; then
        [[ -n "$OCSP_URL" ]] && echo "authorityInfoAccess    = OCSP;URI:$OCSP_URL"
        [[ -n "$CRL_URL"  ]] && echo "crlDistributionPoints  = URI:$CRL_URL"
    else
        echo "noCheck                = ignored"
    fi
} > "$EXT"

# ---- 4. Signature par la CA intermédiaire (inscrite dans db/index.txt) ----
openssl ca -batch -rand_serial -config "$CNF" "${CA_PASSIN[@]}" \
    -extfile "$EXT" -extensions ext -days "$DAYS" \
    -notext -in "$OUT/$NAME.csr" -out "$OUT/$NAME.crt" 2>/dev/null \
    || die "la CA a refusé de signer (phrase de passe ? base index.txt ?)"
chmod 644 "$OUT/$NAME.crt"
cat "$OUT/$NAME.crt" "$CA_CRT" > "$OUT/$NAME.fullchain.crt"
chmod 644 "$OUT/$NAME.fullchain.crt"

# ---- 5. Contrôles automatiques ----
case "$TYPE" in server) P=sslserver ;; client) P=sslclient ;; ocsp) P=ocsphelper ;; esac
openssl verify -CAfile "$ROOT_CRT" -untrusted "$CA_CRT" -purpose "$P" "$OUT/$NAME.crt" >/dev/null \
    || die "le certificat émis ne se vérifie pas"
[[ "$(openssl pkey -in "$OUT/$NAME.key" -pubout)" == "$(openssl x509 -in "$OUT/$NAME.crt" -noout -pubkey)" ]] \
    || die "la clé ne correspond pas au certificat"

info "certificat $TYPE émis : $OUT/$NAME.crt"
openssl x509 -in "$OUT/$NAME.crt" -noout -serial -subject -enddate \
    -ext subjectAltName,extendedKeyUsage | sed 's/^/    /'
