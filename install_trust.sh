#!/usr/bin/env bash
# install_trust.sh - Ajoute (ou retire) la CA racine dans le magasin de
# confiance du système, pour que curl, wget, apt, Python... fassent
# confiance aux certificats de la PKI sans option -k ni --cacert.
#
# Usage : sudo ./install_trust.sh [--remove]
# Gère Debian/Ubuntu (update-ca-certificates) et RHEL/Rocky/Alma/Fedora
# (update-ca-trust). Les navigateurs Firefox/Chrome ont leur propre magasin :
# importer root/root.crt dans Paramètres > Certificats > Autorités.
source "$(dirname "$0")/lib.sh"

[[ $EUID -eq 0 ]] || die "à lancer avec sudo"
[[ -f "$ROOT_CRT" ]] || die "certificat racine introuvable : $ROOT_CRT"
NAME="secuos-root-ca.crt"

# On n'installe qu'un certificat de CA auto-signé : jamais une clé, jamais un certificat feuille
openssl x509 -in "$ROOT_CRT" -noout -ext basicConstraints | grep -q "CA:TRUE" \
    || die "$ROOT_CRT n'est pas un certificat de CA"

if command -v update-ca-certificates >/dev/null; then
    DEST="/usr/local/share/ca-certificates/$NAME"; CMD=(update-ca-certificates --fresh)
elif command -v update-ca-trust >/dev/null; then
    DEST="/etc/pki/ca-trust/source/anchors/$NAME"; CMD=(update-ca-trust extract)
else
    die "outil de magasin de confiance non trouvé (paquet ca-certificates ?)"
fi

if [[ "${1:-}" == --remove ]]; then
    rm -f "$DEST"; "${CMD[@]}" >/dev/null 2>&1 || die "échec de ${CMD[0]}"
    info "CA racine retirée du magasin de confiance"
else
    install -m 644 -o root -g root "$ROOT_CRT" "$DEST"; "${CMD[@]}" >/dev/null 2>&1 || die "échec de ${CMD[0]}"
    info "CA racine installée : $DEST"
    openssl x509 -in "$ROOT_CRT" -noout -subject -fingerprint -sha256 | sed 's/^/    /'
    info "vérifier l'empreinte SHA-256 ci-dessus avec celle annoncée par l'administrateur"
fi
