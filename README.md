# Shellkode Security Audit — Multi-Client AWS Security Posture Dashboard

Full-stack Prowler Scan, Reporting, Scheduling, and Admin Portal inside `Prowler-Module`.

## Features Included

- **Multi-Client & Single/Multi-Account Toggle**: Manage multiple clients; toggle each client between **Single Account** and **Multi-Account** mode.
- **Flexible AWS Authentication (Encrypted at Rest with AES-256-GCM)**:
  - **IAM User** (dedicated Access Key ID + Secret Access Key per account)
  - **Centralized IAM User** (shared hub IAM credentials reused across multiple target accounts, with optional Role ARN / External ID)
  - **IAM Role** (future-ready cross-account AssumeRole ARN + External ID + Session Name)
  - Dynamic mandatory field validation enforced in both UI and API.
- **Scan Dashboard**: Displays Account ID, Account Name, Client, Auth Method, interactive **Multi-Region Toggle Picker** (click multiple AWS regions and save inline), **Scan Now** (single, client, or all clients), **Prowler CSV Import (`input.csv`)**, and live batch status.
- **Automated Report Generation**:
  - **XLSX Report** matching your Python script exactly (`Summary` sheet globally sorted by severity with red/orange/yellow/light-blue highlights + per-service sheets capped at 31 chars).
  - **Single-Account HTML Report** matching your executive resource-based findings template (KPI cards, Service/Severity dropdowns, Search, EC2 grouped columns, Remediation, Cost Impact, Infra Impact).
  - **Consolidated Multi-Account HTML Report per Client** matching your `Multi-Account Security Report.html` template (`Account Name` dropdown, `Service` dropdown, `Severity` dropdown, Search, Overview table, per-account tabs).
- **Summary Dashboard**: Critical vulnerabilities **Bar Chart** by Client & Account Name + **Sortable Vulnerability Table** with direct XLSX/HTML downloads.
- **Admin Portal**:
  - **Overall Client Vulnerability Bar Chart** highlighting the highest-vulnerability client + dropdown & click-to-filter drilldown controls.
  - **Clients, Centralized IAM Profiles & AWS Accounts CRUD**.
  - **Schedule Management** (`node-cron`: Daily, Weekly, Monthly, Custom Cron, Run Now, enable/pause toggle).
  - **Admin Email Acknowledgement** (manage Admin Mail ID(s), SMTP settings with encrypted password, auto-send on completion, test email, delivery audit log).
  - **User Creation & Role Assignment** (`ADMIN`, `ANALYST`, `VIEWER`, optional per-client scoping for viewers).

## Quick Start (Local)

```powershell
cd d:\Harish\Projects\Centralized-Dashboard\Prowler-Module
npm install
.\setup-prowler.ps1   # Installs Prowler CLI into .venv-prowler (Python 3.11-3.13)
npm run build
npm start
```

## Production Deployment (Docker — Includes Prowler CLI)

```bash
cd Prowler-Module
docker compose up -d --build
```

The [Dockerfile](Dockerfile) pre-installs **Python 3 + Prowler CLI** at `/opt/prowler-venv/bin/prowler` and configures `PROWLER_BIN` automatically, so live `prowler aws` scans work out of the box in production.

Open `http://localhost:4000` in your browser.

### Default Admin Login
- **Admin**: `admin@prowlerhub.local` / `Admin@12345`

Additional users (`Security Analyst`, `Viewer`, or extra `Admin` accounts) can be created and managed inside **Admin Portal → Users & Roles**.

## Live Prowler CLI vs Demo Mode

- If `prowler` CLI is installed and on `PATH`, **Mode: Auto** runs real `prowler aws -M csv` scans using the account's configured credentials/role and regions.
- When `prowler` is not installed locally, **Mode: Auto** safely runs **Demo Simulation** (clearly tagged `DEMO`), or you can upload any real Prowler CSV via the **CSV** button to generate exact XLSX & HTML reports immediately.

## Security Notes

- AWS secret keys and SMTP passwords are encrypted at rest using **AES-256-GCM** with `PROWLER_MASTER_KEY` env var (or an auto-generated `server/data/.master.key` file excluded by `.gitignore`).
- User passwords are hashed with **scrypt** + per-user random salt.
- API responses never return plaintext secret keys or password hashes.
- Change default seeded passwords and set `PROWLER_MASTER_KEY` + `JWT_SECRET` before deploying to production.
