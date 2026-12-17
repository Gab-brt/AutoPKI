#!/usr/bin/env bash
# ocsp.sh - Répondeur OCSP : état de révocation en temps réel.
#
# Usage : ocsp.sh server [port]        lance le répondeur (défaut 8888)
#         ocsp.sh check <nom|fichier.crt> [url]
#                                      interroge le répondeur pour un certificat
#
# Le répondeur lit db/index.txt : une révocation faite avec revoke.sh est
# visible immédiatement, sans attendre la prochaine CRL. Il signe ses
# réponses avec un certificat dédié (type ocsp), émis automatiquement.
source "$(dirname "$0")/lib.sh"
DIR="$(cd "$(dirname "$0")" && pwd)"
usage() { sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }
need_ca

case "${1:-}" in
server)
    PORT="${2:-8888}"
    [[ "$PORT" =~ ^[0-9]+$ && "$PORT" -ge 1024 && "$PORT" -le 65535 ]] || die "port invalide"
    R="$PKI_DIR/certs/ocsp-responder"
    [[ -f "$R/ocsp-responder.crt" ]] || "$DIR/issue_cert.sh" ocsp-responder ocsp "ocsp.$PKI_DOMAIN" >/dev/null
    command -v python3 >/dev/null || die "python3 requis pour le serveur HTTP du répondeur"
    info "répondeur OCSP sur http://0.0.0.0:$PORT (Ctrl+C pour arrêter)"
    # Petit serveur HTTP : pour CHAQUE requête, openssl ocsp relit db/index.txt,
    # donc une révocation faite avec revoke.sh est visible immédiatement.
    exec python3 -I - "$PORT" "$INDEX" "$CA_CRT" "$R/ocsp-responder.crt" "$R/ocsp-responder.key" "${OCSP_NREQ:-0}" <<'PY'
import sys, subprocess, tempfile, os
from http.server import HTTPServer, BaseHTTPRequestHandler
port, index, ca, rcert, rkey, nreq = sys.argv[1:7]
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        if not 0 < n <= 8192:
            self.send_error(400); return
        with tempfile.TemporaryDirectory() as d:
            req, resp = os.path.join(d, "req.der"), os.path.join(d, "resp.der")
            with open(req, "wb") as f: f.write(self.rfile.read(n))
            r = subprocess.run(["openssl", "ocsp", "-index", index, "-CA", ca,
                "-rsigner", rcert, "-rkey", rkey, "-nmin", "60",
                "-reqin", req, "-respout", resp], capture_output=True)
            if r.returncode != 0 or not os.path.exists(resp):
                self.send_error(500); return
            body = open(resp, "rb").read()
        self.send_response(200)
        self.send_header("Content-Type", "application/ocsp-response")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def log_message(self, fmt, *a):
        print("[ocsp] requête de %s : %s" % (self.client_address[0], fmt % a), flush=True)
s = HTTPServer(("0.0.0.0", int(port)), H)
if int(nreq):
    for _ in range(int(nreq)): s.handle_request()
else:
    s.serve_forever()
PY
    ;;
check)
    [[ $# -ge 2 ]] || usage
    if [[ -f "$2" ]]; then CERT="$2"
    else valid_name "$2" || die "nom invalide"; CERT="$PKI_DIR/certs/$2/$2.crt"; fi
    [[ -f "$CERT" ]] || die "certificat introuvable : $CERT"
    URL="${3:-http://127.0.0.1:8888}"
    out=$(openssl ocsp -issuer "$CA_CRT" -cert "$CERT" -url "$URL" \
          -CAfile "$ROOT_CRT" -verify_other "$CA_CRT" -no_nonce 2>&1) \
          || { echo "$out" >&2; die "pas de réponse valide du répondeur $URL"; }
    echo "$out" | grep -E ": (good|revoked|unknown)|Reason|Revocation Time|Response verify" | sed 's/^\s*/  /'
    grep -q ": good" <<<"$out"
    ;;
*) usage ;;
esac
