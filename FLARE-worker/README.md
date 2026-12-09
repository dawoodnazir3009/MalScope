# FLARE worker setup

The PC runs MalScope and stores reports in MySQL. FLARE pulls samples over VMware VMnet1, verifies the SHA-256, and returns static findings. The guest needs no local database or portal account.

## Start the PC services

Run this in PowerShell from the PC project folder to start the portal and FLARE listener together:

```powershell
.\Start-MalScope.ps1
```

If port 8444 is already in use, check whether the MalScope listener is already running. HTTP sends the token and samples in plaintext. Keep it on the isolated VMnet1 network.

## Install the worker in FLARE

Copy the standalone `FLARE-worker` folder into the guest and open it in VS Code. It contains its own `backend`, YARA rule, and test fixture. For an offline guest, download Windows Python 3.13 wheels from the `FLARE-worker` folder on your PC before copying it:

```powershell
py -3.13 -m pip download --only-binary=:all: --dest wheelhouse -r backend\requirements-flare-worker.txt
```

Keep `wheelhouse` beside `backend`. In FLARE, open the VS Code PowerShell terminal in the copied folder:

```powershell
Set-Location backend
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --no-index --find-links ..\wheelhouse -r requirements-flare-worker.txt
```

Save only the value after `FLARE_WORKER_TOKEN=` from the **PC's** `backend\.env` into the **guest's** `backend\token.txt`. Keep it on one line without quotes. Then start the guest worker from the copied `FLARE-worker` folder:

```powershell
.\Start-FLARE.ps1
```

The launcher reads `backend\token.txt`. Use `-ServerAddress` and `-Port` if the PC listener address changes. A 401 means the guest reached the listener but its token was rejected.

The PC listener checks both the worker token and the guest IP when `FLARE_WORKER_ADDRESS` is set in `backend/.env`. This PC is configured for guest `192.168.151.132`. If DHCP changes the guest address, update that setting and restart the PC listener. A 403 means the address restriction rejected the connection.

Open **FLARE Monitor** in the PC portal to see guest CPU, memory, and the Windows process tree or list. The worker sends snapshots while it is connected, including when idle. The latest snapshot stays available and is marked stale if the worker stops. The launcher can install the bundled 64-bit Windows `psutil` wheel when it is missing.

When the PC worker token is configured, uploads automatically queue for FLARE. Each verified submission appears in **Downloads → MalScope-Quarantine**. The sample uses its SHA-256 as an extensionless filename. The adjacent `<sha256>.<job-id>.name.json` records the original submitted filename and run ID. Failed verification leaves neither file. Use `-DownloadDirectory` to choose a different directory.

## Verify a report

The standalone worker loads seven exact-hash rules from `infra/yara_rules/known_malware_sha256.yar`. These rules identify the documented sample bytes. Repacking, editing, or scanning a different variant can produce a different hash. The Fauppod rule identifies documented delivery archives by their outer file hash.

The `behavior_*.yar` files label static timing, startup, and socket indicators as **Potential malware**. A match indicates a capability or suspicious combination of imports and strings. The report shows recorded startup changes and public connection destinations separately under **Behavior flags**.

To check a recorded public destination, select it in the report and choose **Check IP with VirusTotal** after confirming it can be shared. The PC uses its `VIRUSTOTAL_API_KEY`. VirusTotal may include the queried address in its public dataset. The portal stores the scanner counts with evidence references and labels malicious or suspicious results as a potential signal. [VirusTotal IP report API](https://docs.virustotal.com/reference/ip-info) · [IP report fields](https://docs.virustotal.com/reference/ip-object)

Open `http://127.0.0.1:5173` on the PC and upload `docs/fixtures/harmless.js`. The finished run appears under the sample's **Reports** tab. **Send to FLARE** queues another run for a sample already in the catalog.

**Job history** shows when the worker last checked in and whether each job is queued, downloading, verified, analyzing, saving, or finished. A worker interruption leaves the attempt eligible for recovery after its three-minute lease expires. **Cancel** revokes a queued or running job; a copy that was already verified may still be in the guest's Downloads. **Retry** queues a fresh run for a failed or canceled job and keeps the original history. Update both the worker and PC listener together so they use the same lease protocol.

Open **YARA Rules** on the PC to edit the **FLARE** rule library. Before claiming a new job, the updated worker verifies and compiles the server's rule set and mirrors it inside the guest under `infra/yara_rules/synced`. Edits and deletions propagate to that managed subfolder. The portal shows **Guest files synchronized** when the worker confirms the current revision on disk. Copy the updated worker package once, then use the portal for later rule changes.

## Import recorded Sysmon behavior

If you already have a Sysmon JSON export, open the copied worker's `backend` folder in the VM and run the importer with the worker's Python environment:

```powershell
python -m app.import_recording 'C:\recordings\sysmon.json' --sha256 '<sample SHA-256>' --stage
```

Leave out `--stage` to validate the recording and preview the matched event counts. Staging keeps the original recording window and prepares it for the next FLARE run of that sample under **Send to FLARE**. An existing different recording for the same SHA-256 is preserved.

From the FLARE worker's `backend` folder, export a short time window from an existing Sysmon recording. Replace the hash and time with the values for that recording:

```powershell
.\export-flare-sysmon.ps1 -Sha256 '<sample-sha256>' -Since '2026-12-05T14:30:00' -Until '2026-12-05T14:35:00'
```

Export before choosing **Send to FLARE**. If a report already exists, send the sample again to save a new report with the imported observations. The default export folder is `backend/evidence`.

Sysmon must be configured to record **SHA-256** for process-creation events. MalScope matches an executable's image hash and follows its descendant process GUIDs to attribute file, registry, network, DNS, and image-load events. Available events depend on the Sysmon configuration. Sysmon records the interpreter's image hash for scripts, so script hashes will generally have no direct match. The portal reports when it finds no matching process. [Microsoft Sysmon event reference](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

In the saved report, **Behavior links** shows recorded parent and child processes and links each process to its observed activity. Export and import again to get process links in an older recording. The evidence agent summarizes those observations separately. A file inspected without a recording yields static findings and an inferred assembly call graph.

**Run timeline** combines job stages and recorded events. **Recording coverage** shows the observed time range, sources, categories, and linked processes. New Sysmon exports also record the requested time window, log, and event IDs. An absent category alone cannot establish whether its sensor was enabled.

Updated exports retain Sysmon process hashes and the connection initiation flag when present. In a saved FLARE report, **Network triage and C2 candidates** ranks public IP and DNS leads from recorded events. A periodicity flag requires at least five distinct timestamps for the same process GUID and endpoint. Review the linked events before treating a lead as C2. **Export IOC CSV** keeps evidence IDs and distinguishes recorded observations from static strings. **Export STIX** exports network observables and the sample hash as STIX 2.1 cyber-observable objects.

For manually attributed observations, place `<sample-sha256>.json` in the same folder. Each record has `category`, `timestamp`, `target`, and optional `detail`. Categories are `process`, `file`, `registry`, `network`, and `image`. When both files exist, the worker uses the Sysmon export.
