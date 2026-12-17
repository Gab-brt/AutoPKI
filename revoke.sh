#!/usr/bin/env bash
# revoke.sh - Révocation d'un certificat et publication de la CRL.
#
# Usage : revoke.sh <nom> [raison]        révoque certs/<nom>/<nom>.crt
#         revoke.sh -c <fichier.crt> [raison]   révoque un fichier précis
#         revoke.sh -g                    régénère seulement la CRL
#
# Raisons (RFC 5280) : unspecified, keyCompromise, CACompromise,
#   affiliationChanged, superseded, cessationOfOperation, certificateHold
#   (défaut : unspecified)
#
# Après révocation, le dossier certs/<nom>/ est déplacé dans
# archive/<nom>-<numéro de série>/ : le nom peut être réutilisé.
source "$(dirname "$0")/lib.sh"

usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }

gen_crl() {
    openssl ca -gencrl -config "$CNF" "${CA_PASSIN[@]}" -crlexts crl_ext \
        -out "$CA_CRL.tmp" 2>/dev/null || die "génération de la CRL impossible"
    mv "$CA_CRL.tmp" "$CA_CRL"; chmod 644 "$CA_CRL"
    cat "$ROOT_CRL" "$CA_CRL" > "$PKI_DIR/crl/all.crl"; chmod 644 "$PKI_DIR/crl/all.crl"   # pour nginx (ssl_crl)
    openssl crl -in "$CA_CRL" -outform DER -out "${CA_CRL%.crl}.der"; chmod 644 "${CA_CRL%.crl}.der"
    local n next
    n=$(openssl crl -in "$CA_CRL" -noout -text | grep -c "Serial Number:" || true)
    next=$(openssl crl -in "$CA_CRL" -noout -nextupdate | cut -d= -f2)
    info "CRL publiée : $CA_CRL ($n certificat(s) révoqué(s), prochaine mise à jour : $next)"
    info "à copier sur le serveur web à l'adresse ${CRL_URL:-<CRL_URL>}"
}

need_ca
ca_passin

CERT=""; NAME=""
case "${1:-}" in
    -g) gen_crl; exit 0 ;;
    -c) [[ $# -ge 2 ]] || usage; CERT="$2"; shift 2 ;;
    ""|-h) usage ;;
    *)  NAME="$1"; shift
        valid_name "$NAME" || die "nom invalide '$NAME'"
        CERT="$PKI_DIR/certs/$NAME/$NAME.crt" ;;
esac
REASON="${1:-unspecified}"
[[ "$REASON" =~ ^(unspecified|keyCompromise|CACompromise|affiliationChanged|superseded|cessationOfOperation|certificateHold)$ ]] \
    || die "raison invalide '$REASON'"
[[ -f "$CERT" ]] || die "certificat introuvable : $CERT"

SERIAL=$(openssl x509 -in "$CERT" -noout -serial | cut -d= -f2)
STATUS=$(awk -F'\t' -v s="$SERIAL" '$4==s {print $1}' "$INDEX")
[[ -n "$STATUS" ]] || die "série $SERIAL inconnue de cette CA (certificat d'une autre PKI ?)"
[[ "$STATUS" == R ]] && die "le certificat $SERIAL est déjà révoqué"

openssl ca -config "$CNF" "${CA_PASSIN[@]}" -revoke "$CERT" -crl_reason "$REASON" 2>/dev/null \
    || die "révocation refusée par OpenSSL"
info "certificat $SERIAL révoqué (raison : $REASON)"

if [[ -n "$NAME" ]]; then
    mkdir -p "$PKI_DIR/archive"
    mv "$PKI_DIR/certs/$NAME" "$PKI_DIR/archive/$NAME-$SERIAL"
    info "fichiers déplacés dans archive/$NAME-$SERIAL"
    [[ "$REASON" == keyCompromise ]] && warn "clé compromise : émettre un nouveau certificat avec une NOUVELLE clé (issue_cert.sh $NAME ...)"
fi
gen_crl
