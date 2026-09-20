# NovaScan — evaluation copy for __CLIENT__

NovaScan is a Dynamic Application Security Testing (DAST) platform. You point it
at a running web application and it crawls the app, sends real attack payloads,
verifies each hit before reporting it, and produces a findings report with
severity, CWE/OWASP mapping, evidence and remediation notes.

Everything runs on your own server. No scan data, target details or reports leave
your network.

## 1. What you need

Everything runs in Docker containers. You do **not** need to install Python,
Node.js, a database, or any other dependency on the machine — Docker is the only
prerequisite.

**Operating system** — any of these:

| OS | Version | Notes |
|---|---|---|
| Linux | Any distribution with Docker Engine 23+ | Recommended for a shared/server install |
| Windows | 10 or 11, 64-bit | Needs Docker Desktop with the WSL2 backend (its default) |
| macOS | 12 Monterey or newer | Intel or Apple Silicon both fine |

Both x86-64 and ARM (Apple Silicon, AWS Graviton) work — the images are built from
source on your machine, so they match its architecture automatically.

**Hardware**

| | Minimum | Recommended |
|---|---|---|
| CPU | 2 cores | 4+ cores — scans run checks in parallel |
| RAM | 4 GB free | 8 GB free |
| Disk | 8 GB free | 15 GB free |

The stack sits at roughly 250 MB of RAM when idle. The headroom is for scanning:
the JavaScript-rendering crawler runs a headless Chromium, which is the memory
spike. Disk goes mostly on the container images (about 3 GB) plus build cache.

**Network**

- Ports **45173** (dashboard) and **48000** (API) must be free on the machine.
  Port 43000 too, but only if you start the optional practice target in step 3.
- **Internet access is required for the first build**, to download the base images
  and dependencies from Docker Hub, PyPI and npm. Budget 5–10 minutes for it.
  After that NovaScan needs no internet — only network access to whatever you
  point it at.
- Firewall-restricted or air-gapped network? Tell us and we'll send pre-built
  images instead, which install without any outside access.

**A note on Docker licensing:** Docker Desktop (Windows/macOS) requires a paid
subscription for larger organisations — currently companies over 250 employees or
over $10M annual revenue. Docker Engine on Linux is free for everyone and has no
such condition, which is another reason a Linux host is the easier choice for a
company install.

## 2. Install Docker, then start it

### Linux

```bash
# Debian / Ubuntu — see docs.docker.com/engine/install for other distributions
sudo apt-get update
sudo apt-get install -y docker.io docker-compose-plugin unzip

# Let your user run Docker without sudo, then log out and back in
sudo usermod -aG docker $USER
```

Then:

```bash
unzip __ZIPNAME__
cd __DIRNAME__
./start.sh
```

### macOS

Install **Docker Desktop for Mac** from docker.com and launch it — wait for the
whale icon in the menu bar to stop animating. Then:

```bash
unzip __ZIPNAME__
cd __DIRNAME__
./start.sh
```

### Windows

Install **Docker Desktop for Windows** from docker.com (accept the WSL2 option
when prompted), then reboot and launch it. Unzip the file with Explorer →
**Extract All**. Then open the extracted folder and pick either route:

**PowerShell** — open the folder, type `powershell` in the address bar, and run:

```powershell
.\start.ps1
```

If Windows blocks the script, allow it for this window only and try again:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

**Or WSL2** — if you prefer working in a Linux shell on Windows. This route works
well, but two things trip people up, so please read both:

*First, how WSL reaches Docker.* The smooth way is to install **Docker Desktop**
and switch on **Settings → Resources → WSL Integration** for your distribution.
Docker then works inside WSL with no further setup. If instead you install Docker
inside WSL yourself (`sudo apt-get install docker.io docker-compose-plugin`), you
must also grant your user access:

```bash
sudo usermod -aG docker $USER
```

and then **fully restart WSL** — closing the terminal is not enough. From a
Windows PowerShell window:

```powershell
wsl --shutdown
```

Reopen your Linux terminal. Without this you get
`permission denied while trying to connect to the Docker daemon socket`.

*Second, where you put the folder.* Copy it onto the Linux filesystem rather than
working from `/mnt/c/...`. Windows drives seen through WSL are slow and have
awkward file permissions:

```bash
cp -r /mnt/c/Users/<you>/Documents/__DIRNAME__ ~/
cd ~/__DIRNAME__
bash start.sh
```

Use `bash start.sh` rather than `./start.sh` — a zip extracted by Windows loses
the executable bit, and `bash` does not care.

### What happens next (all platforms)

The first run builds the images and takes roughly 5–10 minutes; later runs start
in seconds. When it finishes, the script prints your dashboard URL and your
**one-time sign-in details** — copy the username and password somewhere safe.

Open the dashboard: **http://localhost:45173**

Using the machine remotely? Edit `PUBLIC_HOST` in `.env` to the server's hostname
or IP address, then run the start script again.

To stop: `./stop.sh` (or `.\stop.ps1` on Windows). Your scan history is kept.

### If you would rather not use the scripts

They only wrap plain Docker commands. This works anywhere, in any shell:

```bash
docker compose up -d --build      # start (first run builds)
docker compose logs api           # find your sign-in details
docker compose down               # stop
```

The one thing the scripts do for you is create a `.env` file holding
`PUBLIC_HOST` and a generated `DAST_SECRET_KEY`. If you skip them, create that
file yourself first — `docker compose` will tell you if it is missing.

## 3. Signing in

Open **http://localhost:45173** and sign in as **`admin`**.

Your password was **generated for this installation on the first start** and
printed once by the start script, under "Sign-in details". No two installations
share a password, and it is not written in this guide or in any file you received.

Missed it? Read it back from the log on the machine running NovaScan:

```bash
docker compose logs api | grep AUTH
```

> **Set up a password only you know.** The generated one arrived through your
> terminal, so change it after signing in: open the user menu, choose **Account**,
> and use **Change password**. While you are there, turn on **two-factor
> authentication**. Then create a named account for each person under
> **Administration → Users** rather than sharing this login.

To choose your own password instead of the generated one, add
`DAST_ADMIN_USER` and `DAST_ADMIN_PASSWORD` to `.env` **before your first start**.
It needs at least 12 characters with upper case, lower case, digits and symbols.

### If the password is rejected

First find out whether it's really the password. From the machine running
NovaScan:

```bash
curl -s -X POST http://localhost:48000/login \
  -H 'content-type: application/json' \
  -d '{"username":"admin","password":"PASTE-IT-HERE"}'
```

- A reply containing `"token"` means the password is **correct** — the problem is
  the browser reaching the API, not your credentials. Check that
  http://localhost:48000/healthz loads in the same browser.
- `{"detail":"invalid username or password"}` means the password really is wrong,
  usually a copy/paste slip. Re-read it from the log and try again. The same reply
  appears after five wrong tries in a row, when the account locks for 15 minutes —
  wait it out, or unlock it from another admin account.

In the dashboard the two cases look different too: a wrong password shows
*"invalid username or password"*, while a connectivity problem shows *"Failed to
fetch"*.

### Starting over with a fresh password

You have nothing to lose early on, so the simplest reset is to wipe the database
and start again — this deletes all scans and findings:

```bash
docker compose down -v
# optionally set DAST_ADMIN_USER and DAST_ADMIN_PASSWORD in .env first, then:
./start.sh
```

A fresh start prints a new generated password, exactly like the first one.

If you already have scan history worth keeping, don't do that. Use the **bootstrap
token** printed alongside the login line instead — it is an admin API token — and
create a second account with it:

```bash
curl -X POST http://localhost:48000/users \
  -H "authorization: Bearer <bootstrap token from the log>" \
  -H 'content-type: application/json' \
  -d '{"username":"admin2","password":"your-new-password","role":"admin"}'
```

Then sign in as `admin2`.

## 4. Run your first scan

1. Sign in with the username and password from the previous step.
2. Go to **New scan** and paste a target URL, e.g. `https://staging.example.com/`.
   Scope is derived from that URL — the scanner will not touch any other host.
3. Fill in **Authorized by** (your name or email) and tick the confirmation box.
   This attestation is recorded in the audit log and printed on every report.
4. Optionally add credentials under **Authenticated scan** so the crawler can
   reach the logged-in parts of the app — username and password, a session cookie
   (use this for SSO/2FA logins), or an API token.
5. Start the scan and watch it live. When it finishes, open **Issues** to review
   findings, or download the report as **HTML** (for reading and sharing), **JSON**
   (machine-readable) or **SARIF** (for CI and code-scanning dashboards).

**Want to see a full report before touching your own systems?** A deliberately
vulnerable practice app (OWASP Juice Shop, a standard security-training target)
is included but switched off by default:

```bash
docker compose --profile demo up -d      # start it on http://localhost:43000
# scan http://localhost:43000/ from the dashboard
docker compose --profile demo down       # stop it when finished
```

It is reachable only from this machine. Don't run it on an internet-facing host.

## 5. Tips for a useful first scan

- Point it at **staging or a test environment** first, not production. Active
  checks send real payloads and can create data (submitted forms, test records).
- Start with a **crawl depth of 2 and 50–100 pages** to get a quick picture, then
  widen it once you know how long a pass takes.
- Turn on **JavaScript rendering** for React/Angular/Vue applications. Without it
  a single-page app serves an empty shell and the crawler finds almost nothing.
- Give it **credentials**. An unauthenticated scan only sees your login page;
  most of the interesting surface is behind the sign-in.
- Blind/out-of-band checks (SSRF, blind command injection) confirm by making the
  target call back to NovaScan. If the target is on another network, set
  `PUBLIC_HOST` to an address the target can actually reach.

## 6. Evaluation licence

This copy is licensed to **__CLIENT__** and is valid until **__EXPIRES_HUMAN__**
(__DAYS__ days). The dashboard shows a renewal reminder in the final days, and the
API stops serving once the date passes — your data is not deleted, and a renewed
licence file restores access immediately.

To renew or extend, contact us and we'll send a replacement `license.key`. Drop it
in beside `docker-compose.yml`, replacing the existing file, and run `./start.sh`.

## 7. Authorized use only

NovaScan sends genuine attack traffic. Only scan systems you own or have explicit
written permission to test. The scope gate, the authorization confirmation and the
append-only audit log exist so you can prove that — every request, refusal and
authorization is recorded in `docker compose exec api cat /app/data/audit.jsonl`.

## 8. If something goes wrong

| Symptom | What to do |
|---|---|
| The start script says Docker is missing | Install Docker Desktop or Docker Engine + the Compose plugin, then re-run. On Mac/Windows also check Docker Desktop is actually *running*. |
| Windows: "running scripts is disabled on this system" | `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`, then `.\start.ps1` again. |
| `permission denied ... /var/run/docker.sock` | Your user can't use Docker. `sudo usermod -aG docker $USER`, then get a **fresh session** — log out and back in, or in WSL run `wsl --shutdown` from PowerShell and reopen the terminal. Re-running usermod in the same terminal changes nothing. To start immediately without any of that: `sudo bash start.sh`. |
| `'docker compose' is unavailable` | The Compose plugin isn't installed. On Debian/Ubuntu and WSL: `sudo apt-get install -y docker-compose-plugin`. |
| Linux/WSL: "permission denied: ./start.sh" | The zip lost the executable bit. Run `bash start.sh` instead. |
| Port already in use | Something else is on 45173 or 48000. Free the port, or change the left-hand number in `docker-compose.yml` under `ports:`. |
| The build fails downloading packages | The first build needs internet access to Docker Hub, PyPI and npm. Behind a proxy or air-gapped, ask us for pre-built images. |
| Dashboard loads but every action fails | The API is still starting. Give it a minute, then check `docker compose logs api`. |
| Lost the sign-in details | `docker compose logs api \| grep AUTH` |
| "Licence expired" banner | The evaluation period ended — contact us for a renewed `license.key`. |
| A scan finds almost nothing | Enable JavaScript rendering, add login credentials, and raise the page limit. |

Logs for everything: `docker compose logs -f`

Questions or anything unexpected — send us the output of `docker compose logs api`
and we'll take a look.
