# Guide Complet — Syntaxes & Exemples `/npv` et `/dev`

Référence pratique prête à copier-coller pour **Telegram (`@paneldevs_bot`)** et **WhatsApp (`devsvpn-wabot`)**.

---

## Rappels rapides
- **`cfg_id`** : numéro unique après `#` affiché à la création (ex. `#556` → `cfg_id = 556`).
- **`npv_id`** : clé / identifiant NPV fourni par le client (ex. `A94MRfm2ePGSRvVyFtWbPYGDiebqm4ZK04oY9QzFC0w1`).
- **`HWID`** : identifiant de l'appareil Devs-Vpn (ex. `C531-FB53-20D5-8D05`).
- **Formats de durée `<dur>`** : `45m` (minutes), `12h` (heures), `7j` / `30j` (jours), `0` (illimitée).
- **Équilibrage auto** : les nouveaux clients Orange VLESS / NPV sont répartis automatiquement sur le serveur actif le moins chargé (**VPS #2 `#66`** ou **VPS #3 `#64`**).
- **Anti-doublon** : le panel et les bots bloquent la création si une config active/en pause porte déjà le même nom (insensible à la casse).

---

# 1. Commandes **`/npv`** (Telegram — clients & liens VLESS)

| # | Action | Syntaxe exacte | Exemple prêt à copier |
| :---: | --- | --- | --- |
| 1 | Aide intégrée | `/npv` | `/npv` |
| 2 | Créer simple | `/npv create <go> <dur> <max> <nom>` | `/npv create 10 30j 1 Jean` |
| 3 | Créer avec ID/clé NPV client | `/npv create <go> <dur> <max> <nom> <npv_id>` | `/npv create 5 15j 1 Paul A94MRfm2ePGSRvVy...` |
| 4 | Créer groupe (quota commun) | `/npv create <go> <dur> <max> <nom>` *(`max > 1` → `shared` auto)* | `/npv create 20 30j 5 TeamAlpha` |
| 5 | Créer en heures / minutes | `/npv create <go> <Nh\|Nm> <max> <nom>` | `/npv create 2 12h 1 TestRapide` |
| 6 | Créer illimité (Go & durée) | `/npv create 0 0 <max> <nom>` | `/npv create 0 0 1 VIP` |
| 7 | Lister les NPV (pagination) | `/npv list [page]` | `/npv list` · `/npv list 2` |
| 8 | Retrouver / voir la fiche | `/npv info <id\|nom\|npv_id>` | `/npv info Jean` · `/npv info 556` · `/npv info A94MRfm...` |
| 9 | Lier / modifier l'ID NPV | `/npv id <cfg_id> <npv_id>` | `/npv id 556 A94MRfm2ePGSRvVy...` |
| 10 | Afficher le lien `vless://` | `/npv uri <cfg_id>` | `/npv uri 556` |
| 11 | Régénérer UUID (coupe l'ancien `<12s`) | `/npv regen <cfg_id>` | `/npv regen 556` |
| 12 | Limiter appareils simultanés | `/npv max <cfg_id> <n>` | `/npv max 556 3` |
| 13 | Passer en quota commun | `/npv mode <cfg_id> shared` | `/npv mode 556 shared` |
| 14 | Passer en quota individuel | `/npv mode <cfg_id> individual` | `/npv mode 556 individual` |
| 15 | Ajouter des Go | `/npv addgb <cfg_id> <go>` | `/npv addgb 556 5` |
| 16 | Prolonger la durée | `/npv ext <cfg_id> <dur>` | `/npv ext 556 7j` · `/npv ext 556 12h` |
| 17 | Remettre la conso à 0 | `/npv reset <cfg_id>` | `/npv reset 556` |
| 18 | Mettre en pause | `/npv pause <cfg_id>` | `/npv pause 556` |
| 19 | Réactiver / lever alerte partage | `/npv on <cfg_id>` | `/npv on 556` |
| 20 | Révoquer | `/npv off <cfg_id>` | `/npv off 556` |
| 21 | Supprimer définitivement | `/npv del <cfg_id>` | `/npv del 556` |
| 22 | Bloquer TOUS les NPV (`<15s`) | `/npv block` | `/npv block` |
| 23 | Débloquer TOUS les NPV (`<15s`) | `/npv unblock` | `/npv unblock` |

### Équivalents **`/npv`** sur **WhatsApp (`devsvpn-wabot`)**
- Créer simple : `/npv 10 30 Jean`
- Créer complet : `/create npv auto 10 30j 1 Jean`
- Lier ID NPV : `/npvid 556 A94MRfm2ePGSRvVy...`
- Régénérer UUID : `/npvregen 556`
- Limiter appareils : `/npvmax 556 3`
- Mode quota : `/npvmode 556 shared`
- Bloquer / débloquer tous : `/urgence npv_block CONFIRM` · `/urgence npv_unblock CONFIRM`

---

# 2. Commandes **`/dev`** (Telegram — App Devs-Vpn)

| # | Action | Syntaxe exacte | Exemple prêt à copier |
| :---: | --- | --- | --- |
| 1 | Aide intégrée | `/dev` | `/dev` |
| 2 | Code libre (auto VPS #2/#3) | `/dev create auto <go> <dur> <max> <nom>` | `/dev create auto 10 30j 1 Kevin` |
| 3 | Config liée à un HWID précis | `/dev create auto <go> <dur> <max> <HWID>` | `/dev create auto 5 7j 1 C531-FB53-20D5-8D05` |
| 4 | Config groupe (quota commun) | `/dev create auto <go> <dur> <max> <nom>` *(`max > 1` → `shared` auto)* | `/dev create auto 15 7j 10 GroupeVIP` |
| 5 | Config sur un serveur précis | `/dev create <srv_id> <go> <dur> <max> <nom>` | `/dev create 66 10 30j 1 ClientVPS2` |
| 6 | Config MTN quotidienne (ex. 500 Mo/j) | `/dev create <srv_id> <go> <dur> <max> <nom> <daily_go>` | `/dev create 73 0.5 14j 1 Ali 0.5` |
| 7 | Config MTN 1 Go/j | idem avec serveur MTN1 (`#65`, `#78`, `#77`) | `/dev create 78 1 14j 1 Moussa 1` |
| 8 | Créer en heures / minutes | `/dev create auto <go> <Nh\|Nm> <max> <nom>` | `/dev create auto 2 6h 3 TestGroupe` |
| 9 | Créer illimité | `/dev create auto 0 0 <max> <nom>` | `/dev create auto 0 0 1 AdminTest` |
| 10 | Lister les configs App | `/dev list [page]` | `/dev list` · `/dev list 2` |
| 11 | Retrouver / voir la fiche | `/dev info <id\|nom\|code\|hwid>` | `/dev info Kevin` · `/dev info C531-FB53-20D5-8D05` |
| 12 | Limiter appareils / imports max | `/dev max <cfg_id> <n>` | `/dev max 549 5` |
| 13 | Passer en quota commun | `/dev mode <cfg_id> shared` | `/dev mode 549 shared` |
| 14 | Passer en quota individuel | `/dev mode <cfg_id> individual` | `/dev mode 549 individual` |
| 15 | Ajouter des Go | `/dev addgb <cfg_id> <go>` | `/dev addgb 549 10` |
| 16 | Prolonger la durée | `/dev ext <cfg_id> <dur>` | `/dev ext 549 30j` · `/dev ext 549 12h` |
| 17 | Remettre la conso à 0 | `/dev reset <cfg_id>` | `/dev reset 549` |
| 18 | Mettre en pause | `/dev pause <cfg_id>` | `/dev pause 549` |
| 19 | Réactiver | `/dev on <cfg_id>` | `/dev on 549` |
| 20 | Révoquer | `/dev off <cfg_id>` | `/dev off 549` |
| 21 | Supprimer définitivement | `/dev del <cfg_id>` | `/dev del 549` |
| 22 | Kick forcé d'un appareil | `/dev kick <HWID>` | `/dev kick C531-FB53-20D5-8D05` |
| 23 | Bannir un appareil | `/dev ban <HWID>` | `/dev ban C531-FB53-20D5-8D05` |
| 24 | Débannir un appareil | `/dev unban <HWID>` | `/dev unban C531-FB53-20D5-8D05` |
| 25 | Envoyer un message sur l'app client | `/dev msg <HWID> <texte>` | `/dev msg C531-FB53-20D5-8D05 Recharge OK` |

### Équivalents **`/dev`** sur **WhatsApp (`devsvpn-wabot`)**
- Créer complet : `/create app auto 10 30j 1 Kevin`
- Créer MTN 500 Mo : `/code mtn500 2 0.5 14 Ali`
- Créer MTN 1 Go : `/code mtn1g 2 1 14 Moussa`
- Chercher : `/find Kevin`
- Modifier : `/editcfg 549 max_users 5` · `/addgb 549 10` · `/extend 549 7`
- Appareils : `/kick C531-...` · `/ban C531-...` · `/unban C531-...` · `/msg C531-... Salut`

---

## IDs des serveurs utiles (`/servers`)
- **VPS #1 (`77.216.180.202`)** : `#65` MTN 1 Go · `#72` MTN 500 Mo · `#75` Orange SSH *(`#68` Orange VLESS désactivé)*
- **VPS #2 (`109.199.123.171`)** : `#66` Orange VLESS (`DevsVpn2`) · `#78` MTN 1 Go · `#73` MTN 500 Mo · `#76` Orange SSH
- **VPS #3 (`85.190.233.224`)** : `#64` Orange VLESS (`DevsVpn1`) · `#77` MTN 1 Go · `#70` MTN 500 Mo · `#74` Orange SSH
