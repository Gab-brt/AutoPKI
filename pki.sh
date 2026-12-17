#!/usr/bin/env bash
# pki.sh - Point d'entrée unique de la PKI privée SecuOS.
#
# Usage : ./pki.sh <commande> [arguments]
#
#   init [options]            crée la CA racine et la CA intermédiaire   (partie A)
#   issue <nom> <type> [SAN]  émet un certificat server|client|ocsp       (partie B)
#   batch [fichier]           émet tous les certificats de services.conf  (partie B)
#   revoke <nom> [raison]     révoque un certificat et publie la CRL      (partie C)
#   crl                       régénère la CRL (à lancer chaque semaine)   (partie C)
#   renew <nom...>|-e <jours> renouvelle un ou plusieurs certificats      (partie C)
#   verify [-w jours]         audit complet de la PKI                     (partie C)
#   ocsp server|check ...     répondeur OCSP / interrogation              (partie C)
#   trust [--remove]          installe la racine dans le système (sudo)   (partie C)
#   demo-tls                  démonstration TLS / mTLS                    (partie B)
#   demo-cycle                démonstration révocation / renouvellement   (partie C)
#   test                      suite de tests automatiques
#   all                       démonstration complète dans une PKI neuve (./pki-demo)
#
# Variable PKI_DIR : emplacement de la PKI (défaut ./pki)
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
cmd="${1:-help}"; shift || true

case "$cmd" in
    init)       exec "$DIR/init_ca.sh" "$@" ;;
    issue)      exec "$DIR/issue_cert.sh" "$@" ;;
    batch)      exec "$DIR/batch_issue.sh" "$@" ;;
    revoke)     exec "$DIR/revoke.sh" "$@" ;;
    crl)        exec "$DIR/revoke.sh" -g ;;
    renew)      exec "$DIR/renew.sh" "$@" ;;
    verify)     exec "$DIR/verify.sh" "$@" ;;
    ocsp)       exec "$DIR/ocsp.sh" "$@" ;;
    trust)      exec "$DIR/install_trust.sh" "$@" ;;
    demo-tls)   exec "$DIR/demo_tls.sh" ;;
    demo-cycle) exec "$DIR/demo_lifecycle.sh" ;;
    test)       exec "$DIR/test_all.sh" ;;
    all)
        export PKI_DIR="${PKI_DIR:-./pki-demo}"
        [[ -e "$PKI_DIR" ]] && { echo "$PKI_DIR existe déjà : le supprimer avant de relancer la démo" >&2; exit 1; }
        banner() { echo; echo "████ $* ████"; }
        banner "PARTIE A – Création de la PKI";              "$DIR/init_ca.sh"
        banner "PARTIE B – Émission des certificats";        "$DIR/batch_issue.sh"
        banner "PARTIE B – Démonstration TLS / mTLS";        "$DIR/demo_tls.sh"
        banner "PARTIE C – Révocation et renouvellement";    "$DIR/demo_lifecycle.sh"
        ;;
    help|-h|--help) sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//' ;;
    *) echo "commande inconnue : $cmd (./pki.sh help)" >&2; exit 1 ;;
esac
