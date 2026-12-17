@echo off
setlocal
pushd "%~dp0" || (
  echo Could not open the project folder. Extract the ZIP before starting.
  pause
  exit /b 1
)
where py >nul 2>&1
if errorlevel 1 (
  python "00-Python\pe_start_windows.py"
) else (
  py -3 "00-Python\pe_start_windows.py"
)
if errorlevel 1 (
  echo.
  echo Review the error above.
  pause
  popd
  exit /b 1
)
popd
exit /b 0
