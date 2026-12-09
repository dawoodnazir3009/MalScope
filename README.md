# MalScope

Start with the [project guide and presentation walkthrough](docs/PROJECT-GUIDE.md) for the architecture, implementation details, and a five-minute demo.

MalScope is a local malware analysis portal for cataloging samples and inspecting their contents. The current build covers authenticated upload, SHA-256 deduplication, static analysis, x86/x64 PE disassembly, hash-based intelligence, and job history.

## Run locally on Windows

Use Python 3.11–3.13, Node.js 20.19+ or 22.12+, and MySQL Server 8. Start the `MySQL80` service in Windows Services with administrator privileges. Then run these commands from the checkout in PowerShell.

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
.\setup-mysql.ps1
npm.cmd --prefix frontend ci
.\start-localhost.ps1
```

Enter the MySQL administrator password at the prompt. Use `-AdminUser` if the administrator account has a different name. The script creates the `malscope_history` schema, applies migrations with a database-specific application account, and updates the backend configuration. It starts with a fresh catalog and preserves any previous SQLite file. Redis is optional with inline jobs enabled.

Open `http://127.0.0.1:5173`. The portal guides you through creating the first administrator account on a fresh database. If the frontend has already been built, you can also open `http://127.0.0.1:8000/` directly. FastAPI's interactive documentation is at `http://127.0.0.1:8000/docs`.

### Open the portal on a phone

Run `.\Start-MalScope.ps1` on the PC. Connect the phone to the same LAN and open the **Phone and Live Lab URL** printed in PowerShell. When the PC changes networks, the launcher detects the new IPv4 address and subnet and prints the new URL. The PC can keep using `http://127.0.0.1:5173`. See [Live Lab](docs/LIVE-LAB.md) for connection troubleshooting.

### Start the Windows localhost portal automatically

After completing the one-time MySQL setup above, stop any manually started MalScope API and Vite instances. From the checkout root, run:

```powershell
.\start-localhost.ps1 -RegisterAtLogon
```

This starts the API and React portal now and registers a task for the current Windows user's sign-in. Use `.\start-localhost.ps1` for a one-time start. The UI is at `http://127.0.0.1:5173` and logs are under `logs\`. This launcher starts the API and frontend. With `INLINE_JOBS=false`, run MySQL, Redis, and the Celery worker separately as described below.

To stop and remove the automatic startup task, run:

```powershell
Stop-ScheduledTask -TaskName 'MalScope Localhost Portal'
Unregister-ScheduledTask -TaskName 'MalScope Localhost Portal' -Confirm:$false
```

On Linux, use `python3 -m venv .venv`, invoke `../.venv/bin/python` for the backend commands, and use `npm` in place of `npm.cmd`.

## Use MySQL and a worker

From the checkout, run `docker compose -f infra/docker-compose.yml up -d` and wait for MySQL to finish initializing. Copy the MySQL connection string from `backend/.env.example` into `backend/.env`, set `INLINE_JOBS=false`, then run the database migration and create the account again against MySQL.

In a separate terminal with `backend` as the working directory, run:

```powershell
..\.venv\Scripts\python.exe -m celery -A app.worker:celery worker --pool=solo --loglevel=INFO
```

Use the same backend working directory and quarantine configuration for the worker and API. The MySQL/Redis topology uses Celery for static jobs.

## Verify the build

| Area | Check |
| --- | --- |
| Upload | Sign in, upload `docs/fixtures/harmless.js`, then upload it again. Both requests should resolve to the same SHA-256 and the second should display the saved analysis. |
| Hash intelligence | Paste your VirusTotal v3 key after `VIRUSTOTAL_API_KEY=` in the PC's `backend/.env`, restart MalScope, and select a sample under **Threat intelligence**. MalScope queries VirusTotal by SHA-256 and caches file reports for 12 hours. |
| Static analysis | The fixture should match `MalScope_Harmless_Demo`. The Strings tab should display `example.test` and `192.0.2.4`. |
| Disassembly | Upload a known benign x86 or x64 PE, open Disassembly, and jump to an RVA in its executable section. |
| Job tracking | Re-analyze the fixture and check the new job in Job history. |
| Report history | Open the sample's **Reports** tab after re-analysis. View both runs and download each report as JSON. |

Install `backend/requirements-test.txt` in a separate test environment, then run `python -m pytest -q` from `backend`. Build the frontend with `npm run build` from `frontend`.

For a live-schema smoke check on the PC's MySQL database, stop the PC portal and FLARE listener, then run `..\.venv\Scripts\python.exe -m tests.flare_smoke` from `backend`. The check exercises a harmless upload, file download, interrupted-job recovery, report coverage, cancellation, and retry. It rolls back all test rows.

## Sample handling

The application stores uploads under their SHA-256 names outside the served frontend. POSIX file permissions omit execute bits. Windows permissions inherit from the quarantine directory, so keep that directory private to the account running the application. Static analysis reads bytes only. Archives stay unopened. An import category or a high-entropy section is an observation for review, and the stored verdict starts as `unreviewed`.

For a database-free FLARE guest, follow the [FLARE worker setup](docs/FLARE-WORKER.md). The PC stores worker reports in MySQL alongside local reports.

## Evidence analysis and call graphs

Open a FLARE report with recorded observations and choose **Analyze recorded behavior**. The report retains the original observations, and the summary links back to numbered evidence. **Artifact tree** groups recorded paths under file, directory, registry, and image categories. Network and process observations appear in their own groups.

The evidence agent runs on the PC. With no model configured, it produces a rule-based summary. To enable a local language model, run Ollama on `127.0.0.1:11434`, install a model there, set `EVIDENCE_AGENT_MODEL` to that model's name in `backend/.env`, then restart the portal. MalScope sends only bounded observation data to the local model. [Ollama chat API](https://docs.ollama.com/api/chat)

**FLARE Monitor** displays the FLARE guest's resource usage and process inventory independently of the sample queue. In recorded FLARE reports, **Behavior links** uses Sysmon process IDs and GUIDs to connect processes and artifacts to the events that support those links.

Use **Account → Change password** to rotate a portal password and invalidate earlier sign-ins. MySQL and VMware VNC credentials are managed separately.

For a PC-only MySQL server, use `bind-address=127.0.0.1` under `[mysqld]` in the Windows service configuration and restart MySQL80 as an administrator. The FLARE guest only needs access to the worker listener; it connects to neither MySQL nor Ollama.

For an x86 or x64 PE, open **Call Graph**. Select a function or trace from a hexadecimal RVA to see inferred callers, callees, imports, and the selected function's assembly. The graph is bounded and based on file-backed code. Runtime targets and unresolved indirect calls may be absent.

**Analyze assembly** uses the PC's local Ollama service with `CODER_MODEL=qwen2.5-coder:3b` by default. It saves a C-like outline, cited instruction RVAs, and uncertainties for the selected function in MySQL. **Download combined listing** exports one commented text file covering the discovered functions, observed call sites, and any saved model notes. Functions without saved notes are identified in the listing. The evidence agent still uses `EVIDENCE_AGENT_MODEL` for recorded behavior reports.

The [Live Lab setup](docs/LIVE-LAB.md) connects the portal to the FLARE desktop through a local VMware VNC console.

The [architecture diagram](docs/architecture.md) covers the implemented flow. Ghidra, VMware/FLARE guest orchestration, automatic behavior capture, and PDF exports are outside the current build.
#   M a l S c o p e  
 