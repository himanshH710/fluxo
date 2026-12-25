# Demo script (about 3 minutes)

A recorded walk-through that shows the whole loop: detect, correlate, explain, respond safely, prove it with numbers. Practise once without recording, then record.

## Before recording

- Free RAM and close other apps. Start the Ollama app and run `ollama run llama3.2 "hi"` once so the model is loaded and the first answer is fast.
- Use a clean database so the queue shows only the demo: `Remove-Item data\fluxo.db -ErrorAction SilentlyContinue`.
- Set the PIN: put your `FLUXO_PIN_HASH` line in `.env` (see the README).
- **Never show `.env`, API keys or the PIN hash on screen.** Do not run `notepad .env` or `echo $env:...` while recording.
- Open two PowerShell windows side by side, both in the project folder with the virtual environment active. Increase the font size (Ctrl and mouse wheel) so it is readable in a video.
- Free tools for recording: OBS Studio or the Windows Game Bar (Windows key + G).
- Do the firewall step only if you are comfortable with an administrator window. Otherwise skip it and show the refusal of a protected address instead (it needs no admin rights).

## Timeline

### 0:00 to 0:20 — what it is
Show the architecture diagram in the README (open `README.md` in VS Code and press Ctrl+Shift+V for the preview).
Say: "Fluxo is a local-first AI-assisted SOC assistant for Windows. Rules detect, a scoring step groups alerts into incidents, an AI explains them, and a policy gate decides what the AI is allowed to do."

### 0:20 to 1:10 — detect and correlate
Window 1: `python -m agent.run`. Wait for "Baseline recorded".
Window 2, run the attack story:
```powershell
1..30 | ForEach-Object { Set-Content "data\watched\doc_$_.txt" "original" }
```
Wait 10 seconds, then:
```powershell
Copy-Item C:\Windows\System32\cmd.exe "$env:TEMP\dropper.exe"
Start-Process "$env:TEMP\dropper.exe" -ArgumentList "/c ping -n 40 127.0.0.1 > nul" -WindowStyle Minimized
1..30 | ForEach-Object { Set-Content "data\watched\doc_$_.txt" "encrypted and a lot longer now" }
```
Point at window 1: the program-from-Temp alert, the reputation line, then the critical file-change alert and `[INCIDENT P1] ... Probable ransomware-style intrusion`.
Say: "Two separate alerts became one prioritised incident because they share a program and follow attack order."

### 1:10 to 1:50 — explain
Window 2: `python -m interface.cli`
```
/incidents
/incident 1
/report 1
```
Say: "The report is written by a local model. Before I see it, Fluxo checks that the evidence cites real alerts and that no IP, program or technique was invented."

### 1:50 to 2:30 — the AI cannot act on its own
```
block the IP 8.8.8.8
```
Show the refusal (protected address, no prompt shown). Then:
```
stop process number 4
```
Show the refusal. If you do the firewall step in an administrator window:
```
block the IP 93.184.216.34 because I am testing
```
Show the confirmation prompt with the exact arguments, answer `y`, then `unblock the IP 93.184.216.34`.
Finish with `/audit` and say: "Every attempt is in a tamper-evident log."

### 2:30 to 3:00 — proof
Stop with `/quit` and Ctrl+C. Open `docs\results\evaluation.md` (run `python -m tests.eval all` beforehand).
Say: "Detection recall rose from 57% to 76% after tuning, and the remaining misses are documented. In 22 prompt-injection cases, even assuming the model obeys the attacker, nothing ran without approval."

## Clean up after recording

```powershell
Stop-Process -Name dropper -ErrorAction SilentlyContinue
Remove-Item "$env:TEMP\dropper.exe" -ErrorAction SilentlyContinue
Remove-Item data\watched\doc_*.txt -ErrorAction SilentlyContinue
```
If you blocked an address: `netsh advfirewall firewall delete rule name=Fluxo-block-in-93.184.216.34` and the same with `out` (administrator window).

## If something goes wrong on camera

- A slow first model answer: say "the first answer loads the model" and keep going, or cut it in editing.
- No incident appears: wait one more polling cycle (5 seconds) before changing anything.
- The report falls back to the rule-based summary: that is the safety net working. Mention it; it shows the validation is real.
