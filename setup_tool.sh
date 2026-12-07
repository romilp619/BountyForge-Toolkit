#!/usr/bin/env bash

# Install BountyForge and its external command-line dependencies on Kali/Debian.
# Safe to run again: existing tools are detected and skipped.

set -u
set -o pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GO_BIN="${GOBIN:-$HOME/go/bin}"
LOCAL_BIN="$HOME/.local/bin"
PATH_LINE='export PATH="$HOME/go/bin:$HOME/.local/bin:$PATH"'
FAILURES=()

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
RESET='\033[0m'

info() { printf "${YELLOW}[*]${RESET} %s\n" "$*"; }
ok() { printf "${GREEN}[OK]${RESET} %s\n" "$*"; }
warn() { printf "${RED}[!]${RESET} %s\n" "$*"; }

add_path_to_shell() {
    local shell_file
    for shell_file in "$HOME/.zshrc" "$HOME/.bashrc"; do
        touch "$shell_file"
        grep -qxF "$PATH_LINE" "$shell_file" 2>/dev/null || printf '\n%s\n' "$PATH_LINE" >> "$shell_file"
    done
    mkdir -p "$GO_BIN" "$LOCAL_BIN"
    export PATH="$GO_BIN:$LOCAL_BIN:$PATH"
}

install_apt_dependencies() {
    if ! command -v apt-get >/dev/null 2>&1; then
        warn "apt-get not found; this installer currently supports Kali/Debian"
        return 1
    fi

    info "Installing Kali system dependencies"
    if ! sudo apt-get update; then
        warn "apt update failed"
        FAILURES+=("apt-update")
    fi
    if ! sudo apt-get install -y git curl python3 python3-venv python3-pip pipx golang-go libpcap-dev dnsx naabu nuclei; then
        warn "One or more apt packages failed"
        FAILURES+=("apt-packages")
    fi
}

install_go_tool() {
    local name="$1"
    local module="$2"
    local binary="$GO_BIN/$name"

    if [[ -x "$binary" ]]; then
        ok "$name already installed: $binary"
        return 0
    fi
    if ! command -v go >/dev/null 2>&1; then
        warn "Cannot install $name: Go is unavailable"
        FAILURES+=("$name")
        return 1
    fi

    info "Installing $name"
    if GOBIN="$GO_BIN" go install "$module"; then
        ok "$name installed"
    else
        warn "$name installation failed"
        FAILURES+=("$name")
        return 1
    fi
}

install_python_tools() {
    if command -v uro >/dev/null 2>&1; then
        ok "uro already installed: $(command -v uro)"
    elif command -v pipx >/dev/null 2>&1 && pipx install uro; then
        ok "uro installed"
    else
        warn "uro installation failed"
        FAILURES+=("uro")
    fi
}

install_bountyforge_environment() {
    info "Preparing BountyForge Python environment"
    if [[ ! -x "$ROOT_DIR/.venv/bin/python" ]]; then
        python3 -m venv "$ROOT_DIR/.venv" || {
            warn "Could not create .venv"
            FAILURES+=("python-venv")
            return
        }
    fi
    if "$ROOT_DIR/.venv/bin/python" -m pip install --upgrade pip && \
       "$ROOT_DIR/.venv/bin/python" -m pip install -r "$ROOT_DIR/requirements.txt"; then
        ok "BountyForge Python dependencies installed"
    else
        warn "BountyForge Python dependency installation failed"
        FAILURES+=("python-requirements")
    fi
}

verify_tools() {
    local tool path
    local tools=(subfinder httpx gau waybackurls dnsx naabu qsreplace anew uncover uro sourcemapper nuclei)

    printf '\n%-16s %s\n' "TOOL" "PATH"
    printf '%-16s %s\n' "----------------" "------------------------------------------"
    for tool in "${tools[@]}"; do
        path="$(command -v "$tool" 2>/dev/null || true)"
        if [[ -n "$path" ]]; then
            printf "${GREEN}%-16s${RESET} %s\n" "$tool" "$path"
        else
            printf "${RED}%-16s${RESET} %s\n" "$tool" "NOT FOUND"
            [[ " ${FAILURES[*]} " == *" $tool "* ]] || FAILURES+=("$tool")
        fi
    done
}

main() {
    printf '\nBountyForge Kali Tool Setup\n========================\n'
    add_path_to_shell
    install_apt_dependencies

    install_go_tool subfinder github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
    install_go_tool httpx github.com/projectdiscovery/httpx/cmd/httpx@latest
    install_go_tool gau github.com/lc/gau/v2/cmd/gau@latest
    install_go_tool waybackurls github.com/tomnomnom/waybackurls@latest
    install_go_tool qsreplace github.com/tomnomnom/qsreplace@latest
    install_go_tool anew github.com/tomnomnom/anew@latest
    install_go_tool uncover github.com/projectdiscovery/uncover/cmd/uncover@latest
    install_go_tool sourcemapper github.com/denandz/sourcemapper@latest

    install_python_tools
    install_bountyforge_environment
    verify_tools

    if ((${#FAILURES[@]})); then
        printf '\n'
        warn "Setup completed with failures: ${FAILURES[*]}"
        printf 'Run this script again after correcting the reported error.\n'
        exit 1
    fi

    printf '\n'
    ok "All BountyForge tools are ready"
    printf 'Start BountyForge with:\n  cd %q\n  source .venv/bin/activate\n  python3 bountyforge.py\n' "$ROOT_DIR"
}

main "$@"
