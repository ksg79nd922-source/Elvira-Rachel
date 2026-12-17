# PE Backup for Windows

Requires Python 3.10 or later. The web interface runs locally at `http://127.0.0.1:8765/`.

## Start the tool

1. Extract the ZIP and double-click **start_windows_tool.bat**.
2. Each time you start the tool, paste the full source folder path and press Enter, then paste the full backup folder path and press Enter. You can paste paths directly from File Explorer, including drive and UNC paths.
3. The launcher opens the browser using those two folders for this session. Keep the launcher window open while using the page. Close it and launch again to enter a different pair.

The launcher uses these paths in memory and creates no configuration file. Scan reports are saved in `02-Reports` and record which folders were scanned.

## Browse, search, scan and copy

- Use **Search source level** for the source folder's immediate contents. Each expanded folder has its own name search. Search covers files and folders at that level.
- Click a folder name or its arrow to show or hide that folder's immediate contents. Check the items you want to scan. Checking a folder includes all its contents, including items hidden by a search.
- Click **Scan** for source and backup sizes and comparison statuses. **Match** means matching structure and SHA-256 file contents at scan time. **Different** means the corresponding backup exists and differs. **Not backed up** means the corresponding backup is absent.
- **Copy** becomes available once the current selection is scanned. Copy reuses the scan's file list and verification results. It preserves existing files and uses SHA-256 to verify new files. It also creates missing empty directories.
