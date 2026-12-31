# Devs-Panel v3.0 — Bot Telegram de Contrôle (Go 1.26)

Bot officiel **@paneldevs_bot** connecté directement à la base PostgreSQL locale (`devsvpn`, schéma `devs_vpn`) du VPS #2 (`109.199.123.171`).

## Fichiers
- `main.go` — boucle Telegram, API helpers, profil/commandes, PBKDF2-SHA256 (`120 000` itérations, compatible panel web), boucle d'alertes
- `ui.go` — dashboard live, trafic 7j, en ligne, top 10, audit, helpers UI
- `wizard.go` — assistant complet de création de config (`/create`) : App/NPV, 12 serveurs + secours, client HWID / code libre / groupe / broadcast, quota custom (total/journalier), durée custom, max importations, débit
- `views.go` — vues CRUD complètes (configs, groupes, appareils, forfaits, codes MB, revendeurs, admins B, serveurs, commandes/tickets/pubs, mises à jour apps, SNI)
- `handlers.go` — routage des commandes, callbacks inline et états d'assistant
- `devsvpn-tgbot.service` — unité systemd pour VPS #2
- `.env.example` — modèle de variables d'environnement (ne jamais commiter `.env`)
- `bot-logo.jpg` — logo officiel du bot

## Compilation
```bash
go vet ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o devsvpn-tgbot .
```

## Déploiement & connexion (VPS #2)
1. Créer `/opt/devsvpn-tgbot/.env` (`chmod 600`) à partir de `.env.example` avec le vrai `TG_BOT_TOKEN`, `TG_ADMIN_IDS` et `DATABASE_URL`.
2. Copier le binaire dans `/opt/devsvpn-tgbot/devsvpn-tgbot` (`chmod +x`).
3. Installer le service systemd :
```bash
cp devsvpn-tgbot.service /etc/systemd/system/devsvpn-tgbot.service
systemctl daemon-reload
systemctl enable --now devsvpn-tgbot.service
```
4. Logs :
```bash
journalctl -u devsvpn-tgbot.service -f
```
