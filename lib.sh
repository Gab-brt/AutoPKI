# lib.sh - chemins et fonctions communs à tous les scripts de la PKI.
# À inclure avec :  source "$(dirname "$0")/lib.sh"
#
# Arborescence de la PKI ($PKI_DIR, par défaut ./pki) :
#   pki.env                 paramètres choisis à l'initialisation (domaine, URLs)
#   root.cnf                configuration de la CA racine
#   openssl.cnf             configuration de la CA intermédiaire (émettrice)
#   root/root.key|crt|pass  CA racine (à garder HORS LIGNE en production)
#   root/db/ root/newcerts/ base des certificats signés par la racine
#   ca/ca.key|crt|pass      CA intermédiaire, qui signe les certificats des services
#   ca/chain.crt            intermédiaire + racine
#   db/index.txt, serial    base des certificats émis par l'intermédiaire
#   newcerts/               copie de chaque certificat émis (par numéro de série)
#   crl/root.crl, crl/ca.crl  listes de révocation
#   certs/<nom>/            clé, CSR, certificat et fullchain de chaque service
#   archive/<nom>-<serie>/  anciens certificats (révoqués ou remplacés)

set -euo pipefail
export LC_ALL="${LC_ALL:-C.UTF-8}"
umask 077

PKI_DIR="${PKI_DIR:-./pki}"; export PKI_DIR
ROOT_DIR="$PKI_DIR/root"
CA_DIR="$PKI_DIR/ca"
ROOT_CNF="$PKI_DIR/root.cnf"
CNF="$PKI_DIR/openssl.cnf"
ROOT_CRT="$ROOT_DIR/root.crt"
CA_CRT="$CA_DIR/ca.crt"
CHAIN="$CA_DIR/chain.crt"
ROOT_CRL="$PKI_DIR/crl/root.crl"
CA_CRL="$PKI_DIR/crl/ca.crl"
INDEX="$PKI_DIR/db/index.txt"

# Paramètres enregistrés par init_ca.sh
PKI_DOMAIN="secuos.lan"
PKI_NET="192.168.0.0/16"
OCSP_URL=""
CRL_URL=""
[[ -f "$PKI_DIR/pki.env" ]] && source "$PKI_DIR/pki.env"

die()  { echo "ERREUR : $*" >&2; exit 1; }
info() { echo "[$(basename "$0" .sh)] $*"; }
warn() { echo "[$(basename "$0" .sh)] ATTENTION : $*" >&2; }

need_ca() {
    [[ -f "$CNF" && -f "$CA_CRT" && -f "$ROOT_CRT" ]] \
        || die "PKI introuvable dans $PKI_DIR (lancer d'abord ./pki.sh init)"
}

# Remplit le tableau CA_PASSIN (phrase de passe de la CA intermédiaire).
# Sans fichier, OpenSSL demandera la phrase de passe au clavier.
ca_passin() {
    local f="${CA_PASS_FILE:-$CA_DIR/ca.pass}"
    CA_PASSIN=()
    [[ -f "$f" ]] && CA_PASSIN=(-passin "file:$f")
    return 0
}

valid_name() { [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$ ]]; }

# ip_in_net 192.168.56.10 192.168.0.0/16  -> vrai si l'adresse est dans le réseau
ip_to_int() {
    local IFS=. a b c d
    read -r a b c d <<< "$1"
    for o in "$a" "$b" "$c" "$d"; do [[ "$o" =~ ^[0-9]+$ && "$o" -le 255 ]] || return 1; done
    echo $(( (a << 24) | (b << 16) | (c << 8) | d ))
}
ip_in_net() {
    local ip net bits mask
    ip=$(ip_to_int "$1") || return 1
    net=$(ip_to_int "${2%/*}") || return 1
    bits="${2#*/}"
    mask=$(( bits == 0 ? 0 : (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF ))
    (( (ip & mask) == (net & mask) ))
}

# Masque réseau en notation pointée, pour nameConstraints (16 -> 255.255.0.0)
bits_to_mask() {
    local m=$(( $1 == 0 ? 0 : (0xFFFFFFFF << (32 - $1)) & 0xFFFFFFFF ))
    echo "$(( (m >> 24) & 255 )).$(( (m >> 16) & 255 )).$(( (m >> 8) & 255 )).$(( m & 255 ))"
}

# Fichier unique contenant les deux CRL (pour openssl verify -crl_check_all)
all_crls() {
    local out; out="$(mktemp)"
    cat "$ROOT_CRL" "$CA_CRL" > "$out"
    echo "$out"
}
