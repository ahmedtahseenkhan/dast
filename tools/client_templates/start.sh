#!/usr/bin/env bash
# Start NovaScan. Safe to re-run at any time — it only creates what is missing.
set -euo pipefail
cd "$(dirname "$0")"

# Running under Windows Subsystem for Linux changes the advice we give, so detect
# it once. WSL sets WSL_DISTRO_NAME; /proc/version is the fallback.
is_wsl() {
  [ -n "${WSL_DISTRO_NAME:-}" ] || grep -qi microsoft /proc/version 2>/dev/null
}

if ! command -v docker >/dev/null 2>&1; then
  echo "Docker is not installed. Install Docker Desktop (Mac/Windows) or Docker"
  echo "Engine + the compose plugin (Linux), then run ./start.sh again."
  exit 1
fi

if ! docker compose version >/dev/null 2>&1; then
  echo "'docker compose' is unavailable. Update Docker to a version that includes"
  echo "the Compose plugin (Docker Desktop 4.x or Docker Engine 23+)."
  echo
  echo "On Debian/Ubuntu (including WSL):  sudo apt-get install -y docker-compose-plugin"
  exit 1
fi

# Talking to the daemon is the step that fails most often, and the raw error is
# noisy, so diagnose it here and print the actual fix.
if ! docker info >/dev/null 2>&1; then
  daemon_err="$(docker info 2>&1 || true)"
  case "$daemon_err" in
    *"permission denied"*)
      # Very common: the user ran `usermod -aG docker` but is still in the shell
      # session that predates it, so the group is not active yet. /etc/group knows
      # about the membership even when the current process does not — if that is
      # the situation, just re-run ourselves with the group applied.
      me="$(id -un)"
      in_group_now="$(id -nG 2>/dev/null | tr ' ' '\n' | grep -cx docker || true)"
      in_group_file="$(getent group docker 2>/dev/null | cut -d: -f4 | tr ',' '\n' | grep -cx "$me" || true)"
      if [ "$in_group_now" = "0" ] && [ "$in_group_file" != "0" ] \
         && [ -z "${NOVASCAN_GROUP_RETRY:-}" ] && command -v sg >/dev/null 2>&1; then
        echo "Your account is in the 'docker' group, but this shell started before"
        echo "that change. Re-running with the group applied..."
        echo
        script="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
        NOVASCAN_GROUP_RETRY=1 exec sg docker -c "bash '$script'"
      fi

      echo "Docker is installed, but this user is not allowed to use it."
      echo
      if [ "$in_group_file" != "0" ]; then
        echo "Your account IS already in the 'docker' group — this terminal simply"
        echo "started before that change, and group membership only applies to new"
        echo "sessions. You need a fresh session, not another usermod."
      else
        echo "Add your account to the 'docker' group:"
        echo "    sudo usermod -aG docker \$USER"
        echo
        echo "Then get a fresh session, because the change does not apply to this one:"
      fi
      echo
      if is_wsl; then
        echo "  In a Windows PowerShell window (not this terminal), run:"
        echo "      wsl --shutdown"
        echo "  Wait ten seconds, reopen your Linux terminal, come back to this"
        echo "  folder and run:  bash start.sh"
      else
        echo "  Log out and back in, then run:  bash start.sh"
      fi
      echo
      echo "Or skip all of that and start it right now as root:"
      echo "      sudo bash start.sh"
      echo "  (that works fine — just keep using sudo for start.sh and stop.sh"
      echo "   afterwards, so the files stay readable by the same account)"
      if is_wsl; then
        echo
        echo "Longer term on Windows, Docker Desktop with Settings > Resources >"
        echo "WSL Integration switched on for this distro avoids this entirely."
      fi
      ;;
    *)
      echo "Docker is installed but the daemon is not responding."
      echo
      if is_wsl; then
        echo "On Windows: start Docker Desktop and wait for it to say 'Engine running',"
        echo "or if you installed Docker inside WSL: sudo service docker start"
      else
        echo "Start it with:  sudo systemctl start docker"
        echo "On Mac/Windows: launch Docker Desktop and wait for it to finish starting."
      fi
      echo
      echo "Docker reported:"
      echo "$daemon_err" | head -3 | sed 's/^/    /'
      ;;
  esac
  exit 1
fi

# Running from a Windows drive under WSL works, but it is slow and has odd file
# permissions. Say so once rather than let it look like a hang.
case "$PWD" in
  /mnt/[a-z]/*)
    echo "Note: this folder lives on a Windows drive ($PWD)."
    echo "      Builds and scans are noticeably faster from the Linux filesystem."
    echo "      To move it:  cp -r \"$PWD\" ~/ && cd ~/$(basename "$PWD") && ./start.sh"
    echo
    ;;
esac

# First run: create .env with a generated encryption key. It is machine-local and
# never leaves this server. Keep it — losing it makes stored target-login
# credentials unreadable.
if [ ! -f .env ]; then
  echo "First run — creating .env"
  secret="$(openssl rand -hex 32 2>/dev/null || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  cat > .env <<EOF
# Hostname or IP this server is reached at. Leave as localhost if you use
# NovaScan from this machine; set it to the server's address to reach the
# dashboard from another machine, then re-run ./start.sh.
PUBLIC_HOST=localhost

# Encrypts stored target-login credentials. Generated once; do not change it.
DAST_SECRET_KEY=$secret

# Dashboard sign-in. On the FIRST start NovaScan creates an 'admin' account with a
# password generated for this installation and prints it once (this script shows it
# below). Nothing is stored here, so no two installations share a password. Sign in,
# then create a per-user account for each person rather than sharing this login.
# To choose your own instead, add DAST_ADMIN_USER and DAST_ADMIN_PASSWORD here
# BEFORE the first ./start.sh — 12+ characters, mixed upper, lower, digits, symbols.
EOF
  # Best effort: Windows drives mounted in WSL reject chmod, and that must not
  # abort the run.
  chmod 600 .env 2>/dev/null || true
fi

echo "Starting NovaScan (the first run builds the images and takes a few minutes)..."
if ! docker compose up -d --build; then
  echo
  echo "Start failed — the output above says why. Common causes:"
  echo "  * ports 45173 or 48000 already in use on this machine"
  echo "  * no internet access for the first build (it downloads dependencies)"
  echo "  * not enough free disk — the images need about 3 GB"
  exit 1
fi

# Wait for the API to answer, so the first thing the user sees is a working app.
host="$(grep -E '^PUBLIC_HOST=' .env | cut -d= -f2- | tr -d '"' )"
host="${host:-localhost}"
ready=""
printf 'Waiting for the API'
for _ in $(seq 1 60); do
  if curl -fsS "http://localhost:48000/healthz" >/dev/null 2>&1; then
    ready=1
    echo " — up."
    break
  fi
  printf '.'
  sleep 2
done
if [ -z "$ready" ]; then
  echo
  echo "The API has not answered yet. It may still be starting — check with:"
  echo "    docker compose ps"
  echo "    docker compose logs api"
fi
echo

echo "Dashboard:  http://$host:45173"
echo "API docs:   http://$host:48000/docs"
echo
echo "Sign-in details (generated on the very first start, shown once):"
docker compose logs api 2>/dev/null | grep -E 'AUTH login account created|LICENSE' || true
echo
echo "If no sign-in line appears above, the account was already created on an"
echo "earlier run. Re-read it any time with:  docker compose logs api | grep AUTH"
