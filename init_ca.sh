#!/usr/bin/env bash
# init_ca.sh - Création automatique de la PKI : CA racine + CA intermédiaire.
#
# Usage : init_ca.sh [-d domaine] [-r réseau/bits] [-o organisation] [-i]
#   -d  domaine autorisé pour tous les certificats   (défaut secuos.lan)
#   -r  réseau IP autorisé dans les SAN               (défaut 192.168.0.0/16)
#   -o  nom de l'organisation                         (défaut "Projet SecuOS")
#   -i  phrases de passe saisies au clavier (sinon générées dans des
#       fichiers .pass en droits 600, pratique pour l'automatisation)
#
# Hiérarchie produite :
#   CA racine (ECDSA P-384, 10 ans, auto-signée)  -> à mettre hors ligne
#     └─ CA intermédiaire (ECDSA P-384, 5 ans, pathlen:0, nameConstraints)
#          └─ certificats des services (issue_cert.sh)
source "$(dirname "$0")/lib.sh"

DOMAIN="secuos.lan"; NET="192.168.0.0/16"; ORG="Projet SecuOS"; INTERACTIVE=0
while getopts ":d:r:o:ih" opt; do
    case "$opt" in
        d) DOMAIN="$OPTARG" ;;
        r) NET="$OPTARG" ;;
        o) ORG="$OPTARG" ;;
        i) INTERACTIVE=1 ;;
        *) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
    esac
done

[[ "$DOMAIN" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]] \
    || die "domaine invalide '$DOMAIN'"
[[ "$NET" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]|[12][0-9]|3[0-2])$ ]] && ip_to_int "${NET%/*}" >/dev/null \
    || die "réseau invalide '$NET' (ex. 192.168.0.0/16)"
[[ "$ORG" =~ ^[A-Za-z0-9\ ._-]{1,64}$ ]] || die "organisation invalide '$ORG'"

[[ -e "$ROOT_DIR/root.key" || -e "$CA_DIR/ca.key" ]] \
    && die "une PKI existe déjà dans $PKI_DIR (on ne l'écrase jamais)"

command -v openssl >/dev/null || die "openssl n'est pas installé"
info "OpenSSL : $(openssl version)"

mkdir -p "$ROOT_DIR"/{db,newcerts} "$CA_DIR" "$PKI_DIR"/{db,newcerts,certs,crl,archive}
for d in "$ROOT_DIR/db" "$PKI_DIR/db"; do
    : > "$d/index.txt"
    openssl rand -hex 16 > "$d/serial"     # valeur initiale ; chaque signature utilise -rand_serial (128 bits aléatoires)
    echo 1000 > "$d/crlnumber"
done
ABS="$(cd "$PKI_DIR" && pwd)"

cat > "$PKI_DIR/pki.env" <<EOF
PKI_DOMAIN="$DOMAIN"
PKI_NET="$NET"
OCSP_URL="http://ocsp.$DOMAIN:8888"
CRL_URL="http://pki.$DOMAIN/ca.crl"
EOF

# ---------- Configuration de la CA racine ----------
cat > "$ROOT_CNF" <<EOF
[ ca ]
default_ca = root_ca

[ root_ca ]
dir              = $ABS/root
database         = \$dir/db/index.txt
serial           = \$dir/db/serial
crlnumber        = \$dir/db/crlnumber
new_certs_dir    = \$dir/newcerts
certificate      = \$dir/root.crt
private_key      = \$dir/root.key
default_md       = sha384
default_days     = 1825
default_crl_days = 365
policy           = policy_root
unique_subject   = no
copy_extensions  = none

[ policy_root ]
countryName      = match
organizationName = match
commonName       = supplied

[ req ]
distinguished_name = req_dn
prompt             = no
[ req_dn ]
CN = placeholder

[ v3_root ]
basicConstraints     = critical, CA:TRUE
keyUsage             = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[ v3_intermediate ]
# pathlen:0 -> l'intermédiaire ne peut PAS créer d'autres CA
basicConstraints       = critical, CA:TRUE, pathlen:0
keyUsage               = critical, keyCertSign, cRLSign
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always
# nameConstraints -> même volée, la CA intermédiaire ne peut signer
# que pour notre domaine et notre réseau (pas pour google.com)
nameConstraints        = critical, permitted;DNS:$DOMAIN, permitted;IP:${NET%/*}/$(bits_to_mask "${NET#*/}")
EOF

# ---------- Configuration de la CA intermédiaire (émettrice) ----------
cat > "$CNF" <<EOF
[ ca ]
default_ca = CA_default

[ CA_default ]
dir               = $ABS
database          = \$dir/db/index.txt
serial            = \$dir/db/serial
crlnumber         = \$dir/db/crlnumber
new_certs_dir     = \$dir/newcerts
certificate       = \$dir/ca/ca.crt
private_key       = \$dir/ca/ca.key
crl               = \$dir/crl/ca.crl
default_md        = sha256
default_days      = 199
default_crl_days  = 7
policy            = policy_service
unique_subject    = no
# Les extensions viennent UNIQUEMENT de issue_cert.sh : on ne recopie jamais
# celles demandées dans la CSR (sinon une CSR pourrait réclamer CA:TRUE).
copy_extensions   = none

[ policy_service ]
countryName             = optional
organizationName        = optional
organizationalUnitName  = optional
commonName              = supplied

[ req ]
distinguished_name = req_dn
prompt             = no
[ req_dn ]
CN = placeholder

[ crl_ext ]
authorityKeyIdentifier = keyid:always
EOF

# ---------- Phrases de passe ----------
if [[ $INTERACTIVE -eq 1 ]]; then
    read -rsp "Phrase de passe de la CA racine : " p1; echo
    read -rsp "Phrase de passe de la CA intermédiaire : " p2; echo
    [[ ${#p1} -ge 12 && ${#p2} -ge 12 ]] || die "12 caractères minimum"
    printf '%s\n' "$p1" > "$ROOT_DIR/root.pass"
    printf '%s\n' "$p2" > "$CA_DIR/ca.pass"
    unset p1 p2
else
    openssl rand -base64 32 > "$ROOT_DIR/root.pass"
    openssl rand -base64 32 > "$CA_DIR/ca.pass"
fi
chmod 600 "$ROOT_DIR/root.pass" "$CA_DIR/ca.pass"

# ---------- 1. CA racine ----------
info "1/4 clé de la CA racine (ECDSA P-384, chiffrée AES-256)"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 \
    -aes-256-cbc -pass "file:$ROOT_DIR/root.pass" -out "$ROOT_DIR/root.key"

info "2/4 certificat racine auto-signé (10 ans)"
openssl req -x509 -new -config "$ROOT_CNF" -extensions v3_root \
    -key "$ROOT_DIR/root.key" -passin "file:$ROOT_DIR/root.pass" \
    -subj "/C=FR/O=$ORG/CN=$ORG Root CA" -sha384 -days 3650 \
    -out "$ROOT_CRT"

# ---------- 2. CA intermédiaire ----------
info "3/4 CA intermédiaire signée par la racine (5 ans, pathlen:0, limitée à $DOMAIN et $NET)"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 \
    -aes-256-cbc -pass "file:$CA_DIR/ca.pass" -out "$CA_DIR/ca.key"
openssl req -new -key "$CA_DIR/ca.key" -passin "file:$CA_DIR/ca.pass" \
    -subj "/C=FR/O=$ORG/CN=$ORG Issuing CA 1" -out "$CA_DIR/ca.csr"
openssl ca -batch -rand_serial -config "$ROOT_CNF" -extensions v3_intermediate \
    -passin "file:$ROOT_DIR/root.pass" -notext \
    -in "$CA_DIR/ca.csr" -out "$CA_CRT" 2>/dev/null \
    || die "la racine n'a pas pu signer l'intermédiaire"
cat "$CA_CRT" "$ROOT_CRT" > "$CHAIN"

# ---------- 3. Listes de révocation initiales (vides) ----------
info "4/4 listes de révocation initiales"
openssl ca -gencrl -config "$ROOT_CNF" -passin "file:$ROOT_DIR/root.pass" \
    -out "$ROOT_CRL" 2>/dev/null
openssl ca -gencrl -config "$CNF" -passin "file:$CA_DIR/ca.pass" \
    -crlexts crl_ext -out "$CA_CRL" 2>/dev/null

cat "$ROOT_CRL" "$CA_CRL" > "$PKI_DIR/crl/all.crl"   # les deux CRL, pour nginx (ssl_crl)
chmod 644 "$ROOT_CRT" "$CA_CRT" "$CHAIN" "$ROOT_CRL" "$CA_CRL" "$PKI_DIR/crl/all.crl"
chmod 600 "$ROOT_DIR/root.key" "$CA_DIR/ca.key"

# ---------- Contrôles ----------
openssl verify -CAfile "$ROOT_CRT" "$CA_CRT" >/dev/null \
    || die "la CA intermédiaire ne se vérifie pas avec la racine"

info "PKI créée dans $PKI_DIR"
for c in "$ROOT_CRT" "$CA_CRT"; do
    openssl x509 -in "$c" -noout -subject -enddate | sed 's/^/    /'
done
echo
warn "en production, copier root/root.key et root/root.pass sur un support"
warn "hors ligne (clé USB chiffrée au coffre) puis les SUPPRIMER de ce serveur."
warn "La racine ne sert qu'à signer l'intermédiaire et à publier sa CRL."
