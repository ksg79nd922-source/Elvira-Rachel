#!/bin/zsh

set -u

SCRIPT_DIR="${0:A:h}"
cd "$SCRIPT_DIR" || exit 1

SOURCE_DIR="$SCRIPT_DIR/demo/P_PE_results"
BACKUP_DIR="$SCRIPT_DIR/demo/Tier3_PE_results"
REPORT_DIR="$SCRIPT_DIR/demo/report"
SAMPLE_JOB_NAME="Job001"

mkdir -p "$SOURCE_DIR/$SAMPLE_JOB_NAME" "$BACKUP_DIR" "$REPORT_DIR"

if [[ ! -f "$SOURCE_DIR/$SAMPLE_JOB_NAME/PE_result_example.txt" ]]; then
  cat > "$SOURCE_DIR/$SAMPLE_JOB_NAME/PE_result_example.txt" <<'EOF'
This is a local PE result example.
It represents a file that would normally be stored on the P drive.
EOF
fi

cat > "$SCRIPT_DIR/config.local-demo.json" <<EOF
{
  "source_root": "$SOURCE_DIR",
  "backup_root": "$BACKUP_DIR",
  "report_dir": "$REPORT_DIR"
}
EOF

echo "Starting the interactive PE backup report..."
echo "Keep this window open while selecting and copying files."
python3 "$SCRIPT_DIR/00-Python/pe_backup_web.py" \
  --config "$SCRIPT_DIR/config.local-demo.json"
RESULT=$?

echo
if [[ $RESULT -ne 0 ]]; then
  echo "The interactive report stopped with an error. Review the message above."
  read "?Press Enter to close..."
  exit $RESULT
fi
