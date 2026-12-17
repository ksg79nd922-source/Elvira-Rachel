@echo off
setlocal
pushd "%~dp0" || (
  echo Could not open the project folder. Extract the ZIP before starting.
  pause
  exit /b 1
)
where py >nul 2>&1
if errorlevel 1 (
  python "00-Python\pe_prepare_config.py" --launch
) else (
  py -3 "00-Python\pe_prepare_config.py" --launch
)
if errorlevel 1 (
  echo.
  echo Review the error above. You can update saved paths in 01-Inputs\step_00-input-paths.txt.
  pause
  popd
  exit /b 1
)
popd
exit /b 0
