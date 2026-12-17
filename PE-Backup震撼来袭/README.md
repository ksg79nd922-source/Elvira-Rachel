# PE Backup

Requires Python 3.10 or later. The web interface runs locally at `http://127.0.0.1:8765/`.

## Windows quick start

1. Extract the ZIP and double-click **start_windows_tool.bat**.
2. On the first launch, paste the source and backup folder paths into the launcher when prompted. You can paste directly from File Explorer, including paths such as `P:\PE_Results` and `\\server\share\PE_Results`.
3. The launcher validates the folders, saves `01-Inputs/config.json`, and opens the browser. Keep the launcher window open while using the page. Later launches use the saved paths automatically.

Reports go to `02-Reports` by default. To set up paths before launch or change them later, edit the optional `01-Inputs/step_00-input-paths.txt`. Nonempty settings in that file override the saved paths. An existing `config.json` from an earlier package can also be reused. The launcher keeps a backup before its first update to an existing configuration in `01-Inputs`.

| Folder | Contents |
| --- | --- |
| `00-Python` | Python scripts and the interactive page |
| `01-Inputs` | Editable path input and generated configuration |
| `02-Reports` | HTML, CSV and JSON reports by default |

## Browse, scan and copy

- Open folders to browse one level at a time. Select files and folders across directories using the checkboxes. Selecting a folder includes its contents when scanned.
- Click **Scan** for source and backup sizes and comparison statuses. **Match** means matching structure and SHA-256 file contents at scan time. **Different** means the corresponding backup exists and differs. **Not backed up** means the corresponding backup is absent.
- **Copy** becomes available once the current selection has been scanned. Copy reuses the scan's file list and verification results. Existing files are preserved. New files are copied and verified against SHA-256. Missing empty directories are also created. Rescan to check for changes made since the first scan.
- Scan and Copy show the current path and progress. For the directory listing stage, the final count is known once enumeration finishes. The reports link to file-level details and exact sizes. Refreshing the browser reloads the folder list. A new Scan creates a new report for the selected scope.

## Command line

The separate CLI still supports whole-job reporting and explicit job or root-file copying. It can use the generated Windows configuration.

```powershell
py -3 00-Python/pe_backup_tool.py --config 01-Inputs/config.json
py -3 00-Python/pe_backup_tool.py --config 01-Inputs/config.json --job Job123 --copy
```
