# PKI privée automatisée – Projet SecuOS n°10

Génération automatique, par scripts shell, d'une PKI privée : certificat racine,
CA intermédiaire et certificats par serveur/service, avec révocation (CRL et OCSP),
renouvellement et audit.

Testé avec OpenSSL 3.0 sur Linux (Debian/Ubuntu). Dépendances : `bash`, `openssl`,
`python3` (uniquement pour le répondeur OCSP).

## Démarrage rapide

```bash
./pki.sh all          # démonstration complète dans une PKI neuve (./pki-demo)
./pki.sh test         # 51 tests automatiques

./pki.sh init                                   # crée la PKI dans ./pki
./pki.sh batch                                  # émet les certificats de services.conf
./pki.sh issue vpn server vpn.secuos.lan 192.168.1.1
./pki.sh revoke admin-alice keyCompromise
./pki.sh renew -e 30                            # renouvelle ce qui expire sous 30 jours
./pki.sh verify                                 # audit
./pki.sh ocsp server 8888                       # répondeur OCSP
sudo ./pki.sh trust                             # racine dans le magasin du système
```

## Architecture

```
CA racine  (ECDSA P-384, 10 ans, auto-signée)      -> hors ligne en production
 └─ CA intermédiaire (ECDSA P-384, 5 ans)
      pathlen:0       : ne peut pas créer d'autres CA
      nameConstraints : uniquement *.secuos.lan et 192.168.0.0/16
     ├─ web, ldap, mail  (serveurs, ECDSA P-256, 199 jours, EKU serverAuth)
     ├─ admin-alice      (client mTLS, EKU clientAuth)
     └─ ocsp-responder   (signature des réponses OCSP, EKU OCSPSigning)
```

## Fichiers et répartition

| Partie | Fichier | Rôle |
|---|---|---|
| Commun | `pki.sh` | Point d'entrée unique (`./pki.sh help`) |
| Commun | `lib.sh` | Chemins et fonctions partagés |
| A | `init_ca.sh` | CA racine + intermédiaire, configurations OpenSSL, CRL initiales |
| B | `issue_cert.sh` | Émission d'un certificat serveur / client / OCSP |
| B | `batch_issue.sh`, `services.conf` | Émission en lot, relançable |
| B | `demo_tls.sh` | Démo : 5 scénarios TLS / mTLS |
| B | `nginx-secuos.conf` | Intégration nginx HTTPS + zone /admin en mTLS |
| C | `revoke.sh` | Révocation + publication de la CRL |
| C | `renew.sh` | Renouvellement (nouvelle clé), automatique en cron |
| C | `verify.sh` | Audit : chaînes, révocation, expiration, droits des clés |
| C | `ocsp.sh` | Répondeur OCSP et interrogation |
| C | `install_trust.sh` | Racine dans le magasin de confiance (Debian et RHEL) |
| C | `demo_lifecycle.sh` | Démo : vol de clé, révocation, renouvellement |
| Tests | `test_all.sh` | 51 tests automatiques dans une PKI temporaire |

## Mesures de sécurité

- Clés de CA en ECDSA P-384 chiffrées AES-256 ; toutes les clés en droits 600 (`umask 077`).
- Hiérarchie à deux niveaux : la racine ne sert qu'à signer l'intermédiaire.
- `pathlen:0` et `nameConstraints` : même volée, l'intermédiaire ne peut ni créer
  de sous-CA ni signer pour un autre domaine (vérifié par les tests).
- `copy_extensions = none` : une CSR ne peut pas réclamer `CA:TRUE`.
- Contrôle des entrées : nom, type, SAN (domaine et réseau autorisés), durée.
- Durée de 199 jours par défaut, alignée sur le CA/Browser Forum (200 jours max
  pour les certificats publics depuis le 15/03/2026, 47 jours en 2029).
- Numéros de série aléatoires ; signature SHA-256 / SHA-384.
- Révocation par CRL (7 jours) et par OCSP en temps réel ; URLs dans chaque certificat.
- Renouvellement avec nouvelle clé, ancien certificat révoqué « superseded ».
- Audit automatique avec code de sortie utilisable en supervision.

## En production

1. Lancer `init_ca.sh -i` (phrases de passe au clavier, pas de fichiers `.pass`).
2. Copier `pki/root/` sur un support chiffré hors ligne puis le supprimer du serveur.
3. Cron : `./pki.sh crl` chaque jour, `./pki.sh renew -e 30` chaque nuit, `./pki.sh verify` en supervision.
4. Publier `crl/ca.crl` sur `http://pki.secuos.lan/ca.crl` et lancer le répondeur OCSP.
