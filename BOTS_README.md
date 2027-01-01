# Devs-Vpn — Guide Complet des Bots Telegram & WhatsApp

Documentation détaillée des deux bots Go de contrôle de l'infrastructure **Devs-Vpn** :
- **Bot Telegram (`@paneldevs_bot`)** : `devs-vpn-tgbot/` (service `devsvpn-tgbot.service` sur VPS #2)
- **Bot WhatsApp (`devsvpn-wabot`)** : `devs-vpn-wabot/` (service `devsvpn-wabot.service` sur VPS #2, session PostgreSQL via `whatsmeow`)

---

## 1. Architecture & Sécurité

- **Base de données** : connexion directe à PostgreSQL 16 local (`devsvpn`, schéma `devs_vpn`) sur le VPS #2 (`109.199.123.171`).
- **Zéro secret en dur** : toutes les clés (`TG_BOT_TOKEN`, `TG_ADMIN_IDS`, `DATABASE_URL`, `WA_ADMIN_NUMBERS`) vivent uniquement dans `/opt/devsvpn-tgbot/.env` et `/opt/devsvpn-wabot/.env` (`chmod 600`).
- **Contrôle d'accès strict** :
  - **Telegram** : commandes admin réservées exclusivement aux IDs de `TG_ADMIN_IDS`.
  - **Revendeurs Telegram** : authentification via `/login <user> <pass>` (même hash **PBKDF2-SHA256 `120 000` itérations** que le panel web), accès isolé à leur propre solde/configs/VPS.
  - **WhatsApp** : commandes réservées au mode **« Message à vous-même »** (`IsFromMe`) et aux numéros de `WA_ADMIN_NUMBERS`.
- **Contrôle VPS #1 (`77.216.180.202`) depuis VPS #2** : clé SSH dédiée strictement restreinte à `from="109.199.123.171"` + script `/usr/local/bin/devsvpn-bot-ctl` (autorise uniquement `status-all|start|stop|restart` sur `nginx`, `ws-proxy`, `xray-relay`, `devsvpn-npv-sync`).
- **Équilibrage automatique & anti-doublon** :
  - Nouveaux liens NPV VLESS répartis automatiquement sur le serveur Orange VLESS actif le moins chargé (**VPS #2 `#66`** / **VPS #3 `#64`**).
  - Blocage des doublons actifs/en pause par nom client (insensible à la casse) ou HWID.

---

## 2. Formats de durée acceptés

Partout où un paramètre `<dur>` / `<durée>` est demandé :
- `45m` → 45 minutes
- `12h` → 12 heures
- `7j` / `30j` → 7 / 30 jours
- `0` → illimitée

---

## 3. Commande unifiée `/npv` (Telegram — clients & liens VLESS)

| Action | Commande | Exemple |
| --- | --- | --- |
| Créer (auto VPS #2/#3 + anti-doublon) | `/npv create <go> <dur> <max> <nom> [npv_id]` | `/npv create 10 30j 1 Jean` |
| Créer avec clé/ID NPV client | idem + `npv_id` | `/npv create 5 15j 1 Paul A94MRfm...` |
| Créer un NPV groupe (quota commun) | `max > 1` → mode `shared` auto | `/npv create 20 30j 5 TeamAlpha` |
| Lister | `/npv list [page]` | `/npv list 2` |
| Fiche complète | `/npv info <id\|nom\|npv_id>` | `/npv info Jean` |
| Lier / modifier la clé/ID NPV | `/npv id <cfg_id> <npv_id>` | `/npv id 556 A94MRfm...` |
| Afficher le lien `vless://` | `/npv uri <cfg_id>` | `/npv uri 556` |
| Régénérer UUID (coupe l'ancien `<12s`) | `/npv regen <cfg_id>` | `/npv regen 556` |
| Limite max appareils simultanés | `/npv max <cfg_id> <n>` | `/npv max 556 3` |
| Mode quota | `/npv mode <cfg_id> <shared\|individual>` | `/npv mode 556 shared` |
| Ajouter des Go | `/npv addgb <cfg_id> <go>` | `/npv addgb 556 5` |
| Prolonger | `/npv ext <cfg_id> <dur>` | `/npv ext 556 7j` |
| Remettre conso à 0 | `/npv reset <cfg_id>` | `/npv reset 556` |
| Pause / Réactiver / Révoquer / Suppr. | `/npv pause\|on\|off\|del <cfg_id>` | `/npv pause 556` |
| Blocage global NPV | `/npv block` · `/npv unblock` | `/npv block` |

> **Anti-partage serveur** : `api_vps_npv_sync()` transmet `"max_ip": configs.max_users` aux 3 VPS. `devsvpn-npv-sync.py` coupe immédiatement (`rmu`) et met en pause toute config dépassant sa limite d'IPs simultanées (regroupées par sous-réseau 4G CGNAT `/20`).

---

## 4. Commande unifiée `/dev` (Telegram — App Devs-Vpn)

| Action | Commande | Exemple |
| --- | --- | --- |
| Code libre équilibré | `/dev create auto <go> <dur> <max> <nom>` | `/dev create auto 10 30j 1 Kevin` |
| Config liée à un HWID | `/dev create auto <go> <dur> <max> <HWID>` | `/dev create auto 5 7j 1 C531-FB53-20D5-8D05` |
| Config groupe (quota commun) | `max > 1` → mode `shared` auto | `/dev create auto 15 7j 10 GroupeVIP` |
| Serveur précis (ex. MTN 500 Mo/j) | `/dev create <srv_id> <go> <dur> <max> <nom> [daily_go]` | `/dev create 73 0.5 14j 1 Ali 0.5` |
| Lister / Fiche | `/dev list [page]` · `/dev info <q>` | `/dev info Kevin` |
| Éditer limite / mode / Go / durée / reset | `/dev max\|mode\|addgb\|ext\|reset ...` | `/dev max 549 5` |
| Pause / Réactiver / Révoquer / Suppr. | `/dev pause\|on\|off\|del <id>` | `/dev off 549` |
| Contrôle appareil | `/dev kick\|ban\|unban <HWID>` | `/dev ban C531-FB53-20D5-8D05` |
| Message dans l'app client | `/dev msg <HWID> <texte>` | `/dev msg C531-... Recharge OK` |

---

## 5. Portail Revendeur dans Telegram (`@paneldevs_bot`)

1. Le revendeur envoie en privé au bot :
   ```
   /login <identifiant> <motdepasse>
   ```
2. Il accède uniquement à son espace : solde Go restant, VPS assigné, SNI perso, création **NPV (`2/5/10 Go`)**, **Orange `10 Go`**, **MTN `500 Mo` / `1 Go`**, **`Mes configs`**, et `/logout`.
3. Si son compte est suspendu/supprimé dans le panel web, son accès bot est immédiatement bloqué.

---

## 6. Auto-animation des Groupes & Canaux

### Telegram (`/tgauto`)
- **Détection automatique** : ajoute `@paneldevs_bot` dans ton groupe (ou comme **admin** dans un canal) via `my_chat_member` / `channel_post` — ou manuellement avec `/addtg -100XXXX Nom`.
- **Codes gratuits quotidiens** (`quota_mode='shared'`, équilibré VPS #2/#3) : réglables via **`⚙️ Régler code (Go/h/max)`** (ex. `5 24 20`).
- **Animation programmée** : intervalle en **minutes** (défaut **`45 min`**), via **`⏰ Heure / Intervalle`** (ex. `09:00 45`).
- **Bannières rotatives** : `/opt/devsvpn-tgbot/banners/` (`dragon-antenna.jpg`, `dragon-speed-shield.jpg`, `dragon-logo.jpg`).
- **Stickers** : envoie/transfère n'importe quel sticker en privé à `@paneldevs_bot` pour l'ajouter au pool (jusqu'à 50).
- **Multi-messages perso** : **`✏️ Pub personnalisée`** ajoute chaque message à une file de rotation (jusqu'à 30 textes).
- **Sondages interactifs** : 4 sondages communautaires en rotation automatique.
- **Sécurité** : seul le bouton **`📥 Télécharger Devs-Vpn`** est affiché en public (aucun lien vers le bot admin).

### WhatsApp (`/waauto` sur Telegram, ou commandes directes sur WhatsApp)
- Sélectionne les groupes WhatsApp synchronisés (`wa_groups_cache`) depuis `/waauto` sur `@paneldevs_bot`.
- Commandes directes WhatsApp : `/wagroups`, `/wacode`, `/wapromo`.

---

## 7. Menu Urgence / Maintenance (`/urgence`)

**100% réversible**, aucune donnée supprimée, **confirmation obligatoire** sur chaque action (Telegram : bouton `⚠️ OUI, CONFIRMER` ; WhatsApp : suffixe `CONFIRM`).
- **Bot Telegram, Bot WhatsApp et PostgreSQL restent toujours actifs.**
- **VPS #1 (`77.216.180.202`)** : **Site Download (`nginx:8443`)**, `ws-proxy` MTN, `xray-relay`, `devsvpn-npv-sync`.
- **VPS #2 (`109.199.123.171`)** : `devsvpn-panel-web`, `devsvpn-panel-go`, `xray-relay`, `devsvpn-npv-sync`, `caddy`.
- **Base globale** : blocage global NPV (`npv_global_blocked*`), pause/reprise de toutes les configs actives (`emergency_paused_ids`), fermeture/réouverture serveurs (`emergency_disabled_srvs`) et revendeurs (`emergency_disabled_res`).
- **Boutons maîtres** : `🛑 COUPER TOUT` (`stopall`) et `✅ TOUT RÉOUVRIR` (`startall`).

---

## 8. Commandes WhatsApp principales (`devsvpn-wabot`)

Envoie **`0`** / **`menu`** pour le menu rapide ou **`/all`** pour les **50+ commandes** :
- Supervision : `1` `/status`, `2` `/active`, `3` `/online`, `4` `/top`, `8` `/stats` (graphique 7j), `/audit`, `/versions`
- Création : `/npv <go> <j> <nom>`, `/create <app|npv> <srv_id|auto> <go> <dur> <max> <nom|hwid> [daily]`, `/code <orange|ossh|mtn500|mtn1g> <vps> <go> <j> [nom]`
- NPV avancé : `/npvid <id> <npv_id>`, `/npvregen <id>`, `/npvmax <id> <n>`, `/npvmode <id> <shared|individual>`
- Configs : `/configs [page]`, `/find <q>`, `/cfg <id>`, `/editcfg <id> <champ> <val>`, `/revoke`, `/unrevoke`, `/pause`, `/addgb`, `/extend`, `/resetused`, `/clone`, `/uri`, `/cfgdevs`, `/del`
- Groupes / Appareils : `/groups`, `/grp`, `/grpnew`, `/grpadd`, `/grprm`, `/grpdel` · `/device`, `/kick`, `/ban`, `/unban`, `/msg`, `/note`
- Forfaits / Codes / Revendeurs / Admins / Serveurs : `/plans`, `/codes`, `/resellers`, `/resnew`, `/admins`, `/admnew`, `/servers`, `/srvedit`, `/pending`, `/ads`, `/sni`
- Urgence : `/urgence`, `/urgence stopall CONFIRM`, `/urgence dl_stop CONFIRM`, `/urgence startall CONFIRM`

---

## 9. Compilation & Déploiement (VPS #2)

```bash
# Bot Telegram
cd devs-vpn-tgbot && go vet ./... && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o devsvpn-tgbot .

# Bot WhatsApp
cd devs-vpn-wabot && go vet ./... && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o devsvpn-wabot .

# Services systemd (VPS #2)
systemctl status devsvpn-tgbot.service devsvpn-wabot.service
journalctl -u devsvpn-tgbot.service -f
journalctl -u devsvpn-wabot.service -f
```
