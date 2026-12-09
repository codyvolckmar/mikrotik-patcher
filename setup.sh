#!/bin/bash
set -euo pipefail

echo "╔════════════════════════════════════════════════════════════╗"
echo "║   MikroTik CPE Patch Cycle - Setup                         ║"
echo "╚════════════════════════════════════════════════════════════╝"
echo ""

if ! command -v python3 >/dev/null 2>&1; then
    echo "❌ Python 3 is required but not installed."
    exit 1
fi
echo "✓ Python $(python3 --version | awk '{print $2}') found"

if [ ! -d ".venv" ]; then
    echo "📦 Creating virtual environment..."
    if ! python3 -m venv .venv; then
        echo "❌ Could not create a virtual environment."
        echo "   On Debian/Ubuntu: sudo apt install python3-venv"
        exit 1
    fi
fi

echo "📥 Installing dependencies..."
.venv/bin/python -m pip install --upgrade pip >/dev/null
.venv/bin/pip install -r requirements.txt

if [ ! -f config.yaml ]; then
    cp config.example.yaml config.yaml
    echo "✓ Created config.yaml (edit subnet/baselines if needed)"
fi

echo ""
echo "✓ Setup complete"
echo ""
echo "Start patching:"
echo "  .venv/bin/python patch_cycle.py"
echo ""
echo "Read-only audit of a network:"
echo "  .venv/bin/python patch_cycle.py --subnet 192.168.1.0/24 --read-only"
echo ""
echo "Browser UI:"
echo "  .venv/bin/python web_ui.py --open                 # localhost only"
echo "  .venv/bin/python web_ui.py --iface eth0           # bind to LAN interface"
