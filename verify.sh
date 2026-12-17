#!/usr/bin/env bash
# verify.sh - Audit automatique de toute la PKI.
#
# Usage : verify.sh [-w jours]     (-w : seuil d'alerte d'expiration, défaut 30)
#
# Contrôle :
#   - CA racine et intermédiaire : validité, droits des clés, CRL à jour
#   - chaque certificat de certs/ : chaîne + révocation (CRL), jours restants,
#     correspondance clé/certificat, droits de la clé (600)
# Code de sortie : 0 si tout est OK, 1 s'il y a au moins une erreur
# (utilisable en supervision ou en cron).
source "$(dirname "$0")/lib.sh"

WARN_DAYS=30
[[ "${1:-}" == -w ]] && { [[ "${2:-}" =~ ^[0-9]+$ ]] || die "seuil invalide"; WARN_DAYS="$2"; }
need_ca

errors=0; warnings=0
if [[ -t 1 ]]; then G=$'\e[32m'; R=$'\e[31m'; Y=$'\e[33m'; N=$'\e[0m'; else G=; R=; Y=; N=; fi
pad()  { local s="$1"; while (( ${#s} < 28 )); do s+=" "; done; printf "%s" "$s"; }
ok()   { printf "  %s %sOK%s     %s\n" "$(pad "$1")" "$G" "$N" "$2"; }
bad()  { printf "  %s %sERREUR%s %s\n" "$(pad "$1")" "$R" "$N" "$2"; errors=$((errors+1)); }
attn() { printf "  %s %sALERTE%s %s\n" "$(pad "$1")" "$Y" "$N" "$2"; warnings=$((warnings+1)); }

days_left() {
    local end; end=$(openssl x509 -in "$1" -noout -enddate | cut -d= -f2)
    echo $(( ( $(date -d "$end" +%s) - $(date +%s) ) / 86400 ))
}
perm() { stat -c %a "$1"; }

echo "== Autorités de certification =="
d=$(days_left "$ROOT_CRT"); ok "CA racine" "expire dans $d jours"
if openssl verify -CAfile "$ROOT_CRT" "$CA_CRT" >/dev/null 2>&1; then
    ok "CA intermédiaire" "signée par la racine, expire dans $(days_left "$CA_CRT") jours"
else
    bad "CA intermédiaire" "ne se vérifie pas avec la racine"
fi
for k in "$ROOT_DIR/root.key" "$CA_DIR/ca.key"; do
    [[ -f "$k" ]] || { ok "$(basename "$k")" "absente de ce serveur (hors ligne)"; continue; }
    [[ "$(perm "$k")" == 600 ]] && ok "$(basename "$k")" "droits 600" || bad "$(basename "$k")" "droits $(perm "$k") au lieu de 600"
done
[[ -f "$ROOT_DIR/root.key" ]] && attn "clé racine" "présente en ligne (à déplacer hors ligne en production)"
for crl in "$ROOT_CRL" "$CA_CRL"; do
    next=$(openssl crl -in "$crl" -noout -nextupdate | cut -d= -f2)
    left=$(( ( $(date -d "$next" +%s) - $(date +%s) ) / 86400 ))
    if (( left < 0 )); then bad "$(basename "$crl")" "périmée depuis le $next (revoke.sh -g)"
    elif (( left < 2 )); then attn "$(basename "$crl")" "à régénérer avant le $next"
    else ok "$(basename "$crl")" "valable encore $left jours"; fi
done

echo "== Certificats des services =="
CRLS=$(all_crls); trap 'rm -f "$CRLS"' EXIT
count=0
for crt in "$PKI_DIR"/certs/*/*.crt; do
    [[ -e "$crt" && "$crt" != *.fullchain.crt ]] || continue
    name=$(basename "$crt" .crt); key="${crt%.crt}.key"; count=$((count+1))
    res=$(openssl verify -crl_check_all -CRLfile "$CRLS" -CAfile "$ROOT_CRT" \
          -untrusted "$CA_CRT" "$crt" 2>&1 | grep -m1 -oE "error [0-9]+ at.*|OK$" || true)
    if [[ "$res" != OK ]]; then bad "$name" "${res#*: }"; continue; fi
    if [[ ! -f "$key" ]]; then attn "$name" "clé privée absente"
    elif [[ "$(openssl pkey -in "$key" -pubout)" != "$(openssl x509 -in "$crt" -noout -pubkey)" ]]; then
        bad "$name" "la clé ne correspond pas au certificat"; continue
    elif [[ "$(perm "$key")" != 600 ]]; then bad "$name" "clé en droits $(perm "$key") au lieu de 600"; continue
    fi
    d=$(days_left "$crt")
    if (( d < WARN_DAYS )); then attn "$name" "expire dans $d jours (renew.sh $name)"
    else ok "$name" "valide, non révoqué, expire dans $d jours"; fi
done
(( count == 0 )) && echo "  (aucun certificat émis)"

echo "== Base de la CA =="
v=$(awk -F'\t' '$1=="V"' "$INDEX" | wc -l); r=$(awk -F'\t' '$1=="R"' "$INDEX" | wc -l)
echo "  $v certificat(s) valide(s), $r révoqué(s) dans db/index.txt"
echo
echo "Bilan : $errors erreur(s), $warnings alerte(s)"
(( errors == 0 ))
