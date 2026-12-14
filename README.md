# Devs-Vpn Panel (Vercel + Supabase)

Panneau de contrôle VPN (API mobile + administration + portail client) adapté pour **Vercel Serverless** et **Supabase PostgreSQL**.

## Améliorations par rapport au `app.py` d'origine
- **Base PostgreSQL (Supabase)** au lieu de SQLite local (compatible serverless).
- **Schéma séparé** dans `supabase/schema.sql` (plus de migrations exécutées à chaque requête).
- **Rate-limit persistant** dans la table `rate_limits` (fonctionne entre plusieurs instances Vercel) + lecture d'IP via `X-Vercel-Forwarded-For`.
- **Protection CSRF** sur tous les formulaires d'administration (`POST`).
- **`CODE_PEPPER` obligatoire** (plus de valeur par défaut faible en dur).
- **Validation stricte** des entrées numériques (`days`, `port`, `gb`, `users`) pour éviter les erreurs 500.
- **Branding Devs-Vpn** (Devs-Dylan).

## Déploiement rapide

1. **Supabase :**
   - Créez un projet sur [Supabase](https://supabase.com).
   - Ouvrez **SQL Editor** et exécutez le contenu de `supabase/schema.sql`.
   - Récupérez l'URL **Transaction Pooler** (port `6543`) dans *Connect → Connection string*.

2. **GitHub (`Devs-Dylan`) :**
   - Poussez le dossier `devs-vpn-panel/` dans un dépôt GitHub.

3. **Vercel :**
   - Importez le dépôt sur [Vercel](https://vercel.com).
   - Ajoutez les variables d'environnement (voir `.env.example`) :
     - `ADMIN_PASSWORD`
     - `DATABASE_URL`
     - `CODE_PEPPER`
     - `SECRET_KEY`
     - `BRAND_NAME` (`Devs-Vpn`)
     - `GITHUB_REPO` (`Devs-Dylan/Devs-Vpn`)
   - Déployez !
