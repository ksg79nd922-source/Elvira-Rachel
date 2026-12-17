# PE Backup

Requires Python 3.10 or later. The web interface runs locally at `http://127.0.0.1:8765/`.

## Windows quick start

1. Extract the ZIP.
2. Open `01-Inputs/step_00-input-paths.txt` and paste the source and backup paths after `source_root=` and `backup_root=`. Windows drive paths such as `P:\PE_Results` and UNC paths such as `\\server\share\PE_Results` are supported. For a new configuration, leave `report_dir=` blank to use `02-Reports`.
3. Double-click **start_windows_tool.bat**. The launcher prepares the project directories, checks both drives, writes normalized paths to `01-Inputs/config.json`, and opens the local web page. Keep the launcher window open while using the tool.

An existing `config.json` can be placed in the project root or in `01-Inputs`. Path fields populated in the text input override the corresponding configuration values. The first time an existing configuration in `01-Inputs` is updated, the launcher keeps its original contents in `config.json.bak`. A legacy configuration in the project root is kept in place. If the existing JSON contains unescaped backslashes, paste the paths into the text input.

| Folder | Contents |
| --- | --- |
| `00-Python` | Python scripts, tests, and the interactive page |
| `01-Inputs` | Editable path input and generated configuration |
| `02-Reports` | HTML, CSV and JSON reports by default |

## Browse, scan and copy

- Open folders to browse one level at a time. Select files and folders across directories using the checkboxes. Selecting a folder includes its contents when scanned.
- Click **Scan** for source and backup sizes and comparison statuses. **Match** means matching structure and SHA-256 file contents at scan time. **Different** means the corresponding backup exists and differs. **Not backed up** means the corresponding backup is absent.
- **Copy** becomes available once the current selection has been scanned. Copy reuses the scan's file list and verification results. Existing files are preserved. New files are copied and verified against SHA-256. Missing empty directories are also created. Rescan to check for changes made since the first scan.
- Scan and Copy show the current path and progress. For the directory listing stage, the final count is known once enumeration finishes. The reports link to file-level details and exact sizes. Refreshing the browser reloads the folder list. A new Scan creates a new report for the selected scope.

## Command line and macOS demo

The separate CLI still supports whole-job reporting and explicit job or root-file copying. It can use the generated Windows configuration.

```powershell
py -3 00-Python/pe_backup_tool.py --config 01-Inputs/config.json
py -3 00-Python/pe_backup_tool.py --config 01-Inputs/config.json --job Job123 --copy
```

On macOS, open `start_local_demo.command` to create a small local sample and open the interactive page.
