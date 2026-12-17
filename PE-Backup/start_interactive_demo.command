#!/bin/zsh

set -u
SCRIPT_DIR="${0:A:h}"
cd "$SCRIPT_DIR" || exit 1

if [[ ! -f "$SCRIPT_DIR/config.local-demo.json" ]]; then
  echo "Run start_local_demo.command once to create the local demo configuration."
  read "?Press Enter to close..."
  exit 1
fi

python3 "$SCRIPT_DIR/00-Python/pe_backup_web.py" --config "$SCRIPT_DIR/config.local-demo.json"
if [[ $? -ne 0 ]]; then
  read "?Press Enter to close..."
fi
