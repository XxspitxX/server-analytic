SERVER-ANALYTIC: server security analysis
=========================================

What it does: checks THIS machine (vulnerabilities, ports, processes, malware,
configuration, accounts, files and patches) and tells you what to fix and how.
It never connects to the network, changes nothing and needs no installation.
There are no keys to handle and nothing to configure.

HOW TO USE IT

  Linux / macOS:
    1. Copy the zip to the server and unzip it:    unzip server-analytic-*.zip
    2. Enter the folder:                            cd server-analytic
    3. Run:                                         sudo ./run.sh

  Windows:
    1. Copy the zip and unzip it.
    2. Right-click "run.bat" > Run as administrator.

While it runs, important findings appear on screen.
When it finishes, open the report:   reports/<host>-<date>/report.html
(The report itself is in Spanish.)

WHAT TO DO WITH THE RESULTS

  - The HTML report has a prioritized action plan (P1 first) with the exact
    commands to fix each problem on your system.
  - Guided mode, one finding at a time (Linux/macOS):
        sudo ./bin/server-analytic_linux_amd64 guide --output-dir reports --data-dir data
  - After fixing, run the scan again: the summary shows what was resolved.

FIXING PROBLEMS

  The fix plan groups findings by cause: for example, 100 malware alerts
  inside one package become ONE fix ("reinstall that package"), and 40
  vulnerabilities of one package become "update it to version X".

    Linux / macOS:   sudo ./run.sh fix                     (list of fixes)
                     sudo ./run.sh fix FIX-XXXXXX          (one fix)
                     sudo ./run.sh fix FIX-XXXXXX --steps  (resolve it step by step)
    Windows:         run.bat fix [FIX-XXXXXX] [--steps]    (as Administrator)

  In report.html, each fix has a "Fix" button: it copies that command so you
  can paste it in the server terminal. The report itself never runs anything.

  Apply: some fixes can be applied by the tool, one at a time. It shows the
  exact commands first and you must type the fix ID to confirm; then it
  verifies and re-scans what changed. Every attempt is logged in
  data/fixes/actions.ndjson. To disable Apply on a server, create the file
  /etc/server-analytic/no-apply (Windows: %ProgramData%\server-analytic\no-apply),
  or put an empty file named "no-apply" next to run.sh.

  Step by step: "fix FIX-XXXXXX --steps" (or the "r" key in a fix's detail)
  walks you through one fix, one step at a time. It first lists every step,
  then asks you to type the fix ID. For each step you choose:
    [r] run           only steps backed by the tool's own actions; each one
                      asks you to type "y" (Enter never confirms)
    [m] do it myself  opens YOUR shell with the command shown; nothing is
                      typed into it for you; type "exit" to come back
    [s] skip    [q] stop
  Commands from the guide are never run by the tool. At the end it verifies
  and re-scans what changed. If Apply is disabled, every step is "do it
  myself". Each step is logged in data/fixes/actions.ndjson.

ONE-CLICK RESOLVE (Linux desktop)

  On a Linux machine with a desktop, register the link once (WITHOUT sudo):
        ./run.sh fix --register-link
  The first click on "Resolver" in report.html only copies the command and
  shows how to register. After registering, click "Ya lo registré: abrir la
  terminal" once; from then on that browser opens a terminal with the fix:
  sudo asks for your password, you see the exact commands and you confirm by
  typing the fix ID. Nothing is applied without that confirmation. A report
  from another server is refused. If the app store opens instead of a
  terminal, the link is not registered: click "Volver a solo copiar".
  To force a terminal: SA_TERMINAL="/usr/bin/xterm -e". To remove the link:
        ./run.sh fix --unregister-link

ANALYSIS CONSOLE (filters, charts, live check, optional AI)

  On a machine with a desktop and a browser, open the console WITHOUT sudo:
        ./run.sh console            (Windows: run.bat console)
  It asks for sudo only to read the reports, then prints an address and an
  8-digit pairing code: type the code in the page (it works once). The
  console listens only on 127.0.0.1, never on the network, and closes with
  Ctrl+C or after 30 minutes without use.
  In the console you can filter, sort and chart the findings, export them,
  compare with an earlier scan, click "Comprobar ahora" to see the real
  processes, connections and persistence of a file right now, mark a
  finding as a false positive (with a reason; it expires if the file
  changes), and open the folder or your own terminal there with the
  suggested command shown (nothing is ever typed or run for you).
  Optional AI (vLLM or any OpenAI-compatible server): print the template
        ./bin/server-analytic_<os>_<arch> console --config-template
  save it as ~/.config/server-analytic/console.yaml and set ai.provider.
  Servers outside your network need "allow-remote: true". Secrets are
  masked before sending, and the page shows exactly what was sent.
  To disable the console on a server: create /etc/server-analytic/no-console
  (Windows: %ProgramData%\server-analytic\no-console) or a "no-console" file
  next to run.sh; "no-console-ai" disables only the AI.

SEVERAL SERVERS

  Collect the "reports" folder from every server on one machine (one
  subfolder per server) and run:
        ./bin/server-analytic_linux_amd64 fleet <folder-with-everything> --output fleet
  Open fleet/fleet.html: servers ranked by risk and the most common
  vulnerabilities.

CHECKING THE PACKAGE (optional)

  - Integrity:   sha256sum -c SHA256SUMS
  - Signature:   minisign -Vm SHA256SUMS -p release.pub

NOTES

  - Without root/Administrator rights the scan still works, with less
    coverage (the report lists what was skipped).
  - The vulnerability database is included (folder "base") and loads by
    itself, after its signature is checked.
  - Exit codes: 0 no findings · 1 low · 2 medium · 3 high · 4 critical.
