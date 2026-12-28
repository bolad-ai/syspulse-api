Start-Process powershell -WindowStyle Hidden -ArgumentList '-Command', 'Start-Sleep 3; Start-Process http://127.0.0.1:8000'
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --no-proxy-headers
