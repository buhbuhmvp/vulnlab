@echo off
rem VulnLab - local vulnerable-app lab (localhost only)
rem Learn SQLi + XSS by breaking this app, then compare with the fixed pages.
cd /d "%~dp0"
"C:\Users\voodo\AppData\Local\Python\pythoncore-3.14-64\python.exe" vulnlab.py
pause
