#!/usr/bin/env bash
# bbhunt installer — ProjectDiscovery toolchain, python deps, wordlists,
# payload references, and the bbhunt CLI on your PATH.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SHARE="${BBHUNT_SHARE:-$HOME/.bbhunt}"
BIN="${BBHUNT_BIN:-$HOME/.local/bin}"

blue() { printf '\n\033[34m▸ %s\033[0m\n' "$1"; }
ok()   { printf '\033[32m  ✓ %s\033[0m\n' "$1"; }
warn() { printf '\033[33m  ! %s\033[0m\n' "$1"; }

blue "checking prerequisites"
command -v python3 >/dev/null || { echo "python3 required"; exit 1; }
ok "python3 $(python3 -V | cut -d' ' -f2)"

if ! command -v go >/dev/null; then
  warn "Go not found — the ProjectDiscovery tools need it."
  warn "  macOS:  brew install go"
  warn "  Debian: sudo apt install golang-go   (or install 1.21+ from go.dev)"
  NO_GO=1
else
  ok "go $(go version | awk '{print $3}')"
  export PATH="$PATH:$(go env GOPATH)/bin"
fi

blue "python dependencies"
PYDEPS="pyyaml requests websocket-client"
python3 -m pip install --quiet --upgrade $PYDEPS 2>/dev/null \
  || python3 -m pip install --quiet --break-system-packages --upgrade $PYDEPS
ok "pyyaml, requests, websocket-client"

blue "browser (SPA route discovery, DOM proof, hard logins)"
if python3 -c "
import glob,os,sys
sys.exit(0 if (glob.glob(os.path.expanduser('~/Library/Caches/ms-playwright/chromium-*'))
  or glob.glob(os.path.expanduser('~/.cache/ms-playwright/chromium-*'))
  or os.path.exists('/Applications/Google Chrome.app')) else 1)" 2>/dev/null; then
  ok "chromium available"
else
  printf '    installing chromium via playwright… '
  python3 -m pip install --quiet playwright 2>/dev/null \
    || python3 -m pip install --quiet --break-system-packages playwright
  if python3 -m playwright install chromium >/dev/null 2>&1; then
    printf '\033[32mdone\033[0m\n'
  else
    printf '\033[31mfailed\033[0m\n'
    warn "no browser: SPA route discovery and DOM proof will be unavailable"
    warn "  fix later with: python3 -m playwright install chromium"
    warn "  or point \$BBHUNT_CHROME at a Chromium binary"
  fi
fi

if [ -z "${NO_GO:-}" ]; then
  # "module=binary". The binary name is explicit because a module path ending
  # in /v2 or /v3 basenames to "v2", which then never matches an installed
  # binary and reinstalls dalfox on every run while calling it "v2".
  blue "toolchain (this takes a few minutes)"
  for spec in \
    projectdiscovery/subfinder/v2/cmd/subfinder=subfinder \
    projectdiscovery/dnsx/cmd/dnsx=dnsx \
    projectdiscovery/httpx/cmd/httpx=httpx \
    projectdiscovery/katana/cmd/katana=katana \
    projectdiscovery/nuclei/v3/cmd/nuclei=nuclei \
    projectdiscovery/naabu/v2/cmd/naabu=naabu \
    projectdiscovery/notify/cmd/notify=notify \
    projectdiscovery/cdncheck/cmd/cdncheck=cdncheck \
    projectdiscovery/tlsx/cmd/tlsx=tlsx \
    projectdiscovery/alterx/cmd/alterx=alterx \
    projectdiscovery/asnmap/cmd/asnmap=asnmap \
    projectdiscovery/uncover/cmd/uncover=uncover \
    projectdiscovery/interactsh/cmd/interactsh-client=interactsh-client \
    tomnomnom/anew=anew \
    tomnomnom/unfurl=unfurl \
    tomnomnom/qsreplace=qsreplace \
    tomnomnom/waybackurls=waybackurls \
    tomnomnom/assetfinder=assetfinder \
    lc/gau/v2/cmd/gau=gau \
    lc/subjs=subjs \
    hahwul/dalfox/v2=dalfox \
    ffuf/ffuf/v2=ffuf \
    BishopFox/jsluice/cmd/jsluice=jsluice \
    sensepost/gowitness=gowitness \
    trufflesecurity/trufflehog/v3=trufflehog ; do
    t="${spec%=*}"; name="${spec#*=}"
    if command -v "$name" >/dev/null; then ok "$name (present)"; else
      printf '    installing %s… ' "$name"
      if go install -v "github.com/$t@latest" >/dev/null 2>&1; then
        printf '\033[32mdone\033[0m\n'; else printf '\033[31mfailed\033[0m\n'; fi
    fi
  done

  blue "python tooling"
  for spec in arjun=arjun; do
    pkg="${spec%=*}"; name="${spec#*=}"
    if command -v "$name" >/dev/null; then ok "$name (present)"; else
      printf '    installing %s… ' "$name"
      if python3 -m pip install --quiet "$pkg" 2>/dev/null \
         || python3 -m pip install --quiet --break-system-packages "$pkg" 2>/dev/null; then
        printf '\033[32mdone\033[0m\n'; else printf '\033[33mskipped\033[0m\n'; fi
    fi
  done

  # An interactsh-client older than the server it registers with receives
  # callbacks and cannot decrypt them, which reads as "the target never called
  # back" — a silent false negative on every blind class. Current interactsh
  # needs Go 1.24+, so check the toolchain rather than the binary.
  if command -v interactsh-client >/dev/null; then
    gover="$(go version | awk '{print $3}' | sed 's/go//')"
    if [ "$(printf '%s\n1.24.0\n' "$gover" | sort -V | head -1)" != "1.24.0" ]; then
      warn "Go $gover is too old to build current interactsh-client (needs 1.24+)."
      warn "  An outdated client loses OOB callbacks silently — bbhunt oob detects"
      warn "  this and refuses to report a quiet channel, but you lose blind classes."
      warn "  Fix: upgrade Go, then go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest"
    fi
  fi
fi

blue "references and wordlists  ($SHARE)"
mkdir -p "$SHARE"
clone() {
  local url="$1" dir="$SHARE/$2" depth="${3:-1}"
  if [ -d "$dir/.git" ]; then
    (cd "$dir" && git pull --quiet --depth "$depth" 2>/dev/null) && ok "$2 (updated)" || warn "$2 (pull failed)"
  else
    printf '    cloning %s… ' "$2"
    git clone --quiet --depth "$depth" "$url" "$dir" 2>/dev/null \
      && printf '\033[32mdone\033[0m\n' || printf '\033[31mfailed\033[0m\n'
  fi
}
command -v git >/dev/null && {
  clone https://github.com/danielmiessler/SecLists.git SecLists
  clone https://github.com/swisskyrepo/PayloadsAllTheThings.git PayloadsAllTheThings
  clone https://github.com/KathanP19/HowToHunt.git HowToHunt
} || warn "git not found — skipping reference repos"

# Resolvers for the optional DNS bruteforce stage. Without this file the stage
# falls back to dnsx's defaults, which is slower and more likely to be rate
# limited by the resolvers themselves.
if [ ! -s "$SHARE/resolvers.txt" ] && command -v curl >/dev/null; then
  printf '    fetching resolvers… '
  if curl -sS --max-time 30 -o "$SHARE/resolvers.txt" \
      https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt 2>/dev/null \
      && [ -s "$SHARE/resolvers.txt" ]; then
    printf '\033[32m%s\033[0m\n' "$(wc -l < "$SHARE/resolvers.txt" | tr -d ' ') resolvers"
  else
    printf '\033[33mskipped (BRUTE=1 will use dnsx defaults)\033[0m\n'
  fi
fi

command -v nuclei >/dev/null && { blue "nuclei templates"; nuclei -update-templates -silent 2>/dev/null && ok "templates updated"; }

blue "installing bbhunt"
mkdir -p "$BIN"
ln -sf "$HERE/bin/bbhunt" "$BIN/bbhunt"
chmod +x "$HERE/bin/bbhunt" "$HERE/lib/recon.sh" "$HERE/lib/bbq.sh"
chmod +x "$HERE/lib/req.py" "$HERE/lib/authn.py" "$HERE/lib/browser.py" \
         "$HERE/lib/oob.py" "$HERE/lib/matrix.py" "$HERE/lib/hook_scope.py"
ok "bbhunt -> $BIN/bbhunt"

case ":$PATH:" in
  *":$BIN:"*) ;;
  *) warn "add to your shell profile:  export PATH=\"\$PATH:$BIN\"" ;;
esac
[ -z "${NO_GO:-}" ] && case ":$PATH:" in
  *":$(go env GOPATH)/bin:"*) ;;
  *) warn "add to your shell profile:  export PATH=\"\$PATH:$(go env GOPATH)/bin\"" ;;
esac

cat <<EOF

$(printf '\033[32m✓ installed\033[0m')

  Skills live in   $HERE/skills   (point your agent at this directory)
  References in    $SHARE
  Engagements in   $HERE/engagements   (override with BBHUNT_HOME)

Next:

  # bug bounty
  bbhunt init acme --url https://app.acme.com \\
      --authorized-by "https://hackerone.com/acme" --handle yourname

  # client pentest — window and contact are enforced, not optional
  bbhunt init acme --type pentest --url https://app.acme.com \\
      --authorized-by "SoW-2026-0418, signed 2026-07-30 by J. Okonkwo" \\
      --window 2026-08-01:2026-08-22 --contact "soc@acme.example" \\
      --handle yourname

  bbhunt creds acme --add user_a --role standard --email a+t@you.dev
  bbhunt creds acme --add user_b --role standard --email b+t@you.dev
  export BB_PASS_USER_A=... BB_PASS_USER_B=...

  bbhunt check acme     # preconditions and tooling
  bbhunt recon acme     # scope-filtered discovery
  bbhunt run acme       # launch the agent
  bbhunt run acme --unattended   # nobody watching: capability commands pre-approved

  # what the agent drives itself, all scope-gated and rate-limited
  bbhunt login acme --all         # sessions, incl. second factors generated locally
  bbhunt browse acme routes /app  # real browser: the SPA's own API routes
  bbhunt oob acme start           # callback channel for blind classes
  bbhunt matrix acme probe --owner user_a --as user_b,anon --request "GET /api/x/1" \\
        --owner-data "a string only the owner should see"
  bbhunt api acme                 # swagger / openapi / graphql / actuator
  bbhunt js acme                  # JS bundles: endpoints and secrets
  bbhunt params acme --url '<endpoint>'    # parameters nobody documented
  bbhunt takeover acme --check-http        # dangling CNAMEs
  bbhunt race acme user_a --url '<url>' -X POST -d '{}' --baseline

  # the unattended loop: recon → pick the phase from the files → fresh agent → repeat
  bbhunt auto acme --cycles 12 --interval 90
  bbhunt auto acme --dry-run      # see the first cycle's brief without running it

  Recon stages that are off by default:
    BRUTE=1 bbhunt recon acme     # DNS bruteforce and permutations (loud)
    PORTS=1 bbhunt recon acme     # port discovery beyond 80/443
    SKIP="brute ports js" bbhunt recon acme

  Subfinder API keys go in ~/.config/subfinder/provider-config.yaml.
  Without them you are running about a third of the passive sources.
EOF
