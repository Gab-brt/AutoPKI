#!/usr/bin/env bash
# batch_issue.sh - Émet en une fois tous les certificats listés dans un
# fichier de configuration (par défaut services.conf).
#
# Format d'une ligne :   nom   type   SAN1,SAN2,...
# Les lignes vides et celles qui commencent par # sont ignorées.
# Les certificats déjà présents sont conservés : on peut relancer sans risque.
source "$(dirname "$0")/lib.sh"
DIR="$(cd "$(dirname "$0")" && pwd)"
set +e

CONF="${1:-$DIR/services.conf}"
[[ -f "$CONF" ]] || die "fichier $CONF introuvable"
need_ca

ok=0; skip=0; fail=0
while read -r name type sans _ || [[ -n "${name:-}" ]]; do
    [[ -z "${name:-}" || "$name" == \#* ]] && continue
    if [[ -f "$PKI_DIR/certs/$name/$name.crt" ]]; then
        echo "= $name : déjà émis, ignoré"; skip=$((skip+1)); continue
    fi
    IFS=',' read -r -a san_list <<< "${sans:-}"
    if "$DIR/issue_cert.sh" "$name" "$type" "${san_list[@]}"; then
        ok=$((ok+1))
    else
        echo "! $name : ÉCHEC" >&2; fail=$((fail+1))
    fi
done < "$CONF"

echo "Bilan : $ok émis, $skip déjà présents, $fail en échec"
[[ $fail -eq 0 ]]
