#!/usr/bin/env bash
# renew.sh - Renouvellement des certificats (nouvelle clé à chaque fois).
#
# Usage : renew.sh <nom> [nom ...]   renouvelle les certificats indiqués
#         renew.sh -e <jours>        renouvelle tous ceux qui expirent dans
#                                    moins de <jours> jours (à lancer en cron)
#
# Pour chaque certificat : le type et les SAN sont relus dans l'ancien,
# un nouveau certificat est émis avec une nouvelle clé, puis l'ancien est
# révoqué avec la raison « superseded ». En cas d'échec, l'ancien est remis.
#
# Exemple de crontab (tous les jours à 3h) :
#   0 3 * * *  cd /opt/pki && ./renew.sh -e 30 >> /var/log/pki-renew.log 2>&1
source "$(dirname "$0")/lib.sh"
DIR="$(cd "$(dirname "$0")" && pwd)"

usage() { sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }
need_ca

renew_one() {
    local name="$1" crt type sans serial arch
    valid_name "$name" || { warn "nom invalide '$name'"; return 1; }
    crt="$PKI_DIR/certs/$name/$name.crt"
    [[ -f "$crt" ]] || { warn "$name : aucun certificat à renouveler"; return 1; }

    case "$(openssl x509 -in "$crt" -noout -ext extendedKeyUsage)" in
        *"Server Authentication"*) type=server ;;
        *"Client Authentication"*) type=client ;;
        *"OCSP Signing"*)          type=ocsp ;;
        *) warn "$name : usage du certificat inconnu"; return 1 ;;
    esac
    # "DNS:a, IP Address:1.2.3.4" -> "a 1.2.3.4"
    sans=$(openssl x509 -in "$crt" -noout -ext subjectAltName | tail -n +2 \
           | tr ',' '\n' | sed -E 's/^ *(DNS:|IP Address:)//' | tr '\n' ' ' | sed 's/ *$//')
    serial=$(openssl x509 -in "$crt" -noout -serial | cut -d= -f2)
    arch="$PKI_DIR/archive/$name-$serial"

    info "$name : renouvellement ($type, SAN : $sans)"
    mkdir -p "$PKI_DIR/archive"
    mv "$PKI_DIR/certs/$name" "$arch"
    # shellcheck disable=SC2086
    if ! "$DIR/issue_cert.sh" "$name" "$type" $sans; then
        rm -rf "$PKI_DIR/certs/$name"; mv "$arch" "$PKI_DIR/certs/$name"
        warn "$name : échec, ancien certificat conservé"; return 1
    fi
    "$DIR/revoke.sh" -c "$arch/$name.crt" superseded >/dev/null
    info "$name : ancien certificat $serial révoqué (superseded), archivé dans $arch"
}

[[ $# -ge 1 ]] || usage
rc=0
if [[ "$1" == -e ]]; then
    [[ "${2:-}" =~ ^[0-9]+$ ]] || usage
    secs=$(( $2 * 86400 )); n=0
    for crt in "$PKI_DIR"/certs/*/*.crt; do
        [[ -e "$crt" && "$crt" != *.fullchain.crt ]] || continue
        if ! openssl x509 -in "$crt" -noout -checkend "$secs" >/dev/null; then
            renew_one "$(basename "$crt" .crt)" || rc=1; n=$((n+1))
        fi
    done
    info "$n certificat(s) expirant dans moins de $2 jours traité(s)"
else
    for name in "$@"; do renew_one "$name" || rc=1; done
fi
exit $rc
