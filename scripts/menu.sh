#!/bin/sh
# server-analytic main menu (spec 002, contracts/menu-and-targets.md). POSIX sh.
# Two actions only; every other target is still available via `make help`. Fixing is manual:
# `make fix` or `sudo ./run.sh fix` (not in the menu).
MAKE_CMD="${MAKE:-make}"

pause() { printf '\nPress Enter to return to the menu…'; read -r _ || exit 0; }

show() {
cat <<'MENU'

server-analytic

  1) Build package for servers
  2) Scan this machine
  3) Update the vulnerability database
  4) Refresh rules database (build)
  5) List rule sources
  0) Exit

  Advanced targets: make help
MENU
printf 'Choose an option: '
}

while true; do
  show
  if ! read -r opt; then echo; exit 0; fi
  case "$opt" in
    1) $MAKE_CMD --no-print-directory package ;;
    2) SA_FROM_MENU=1 $MAKE_CMD --no-print-directory analyze ;;
    3) # Instala la base creada en dist/db/latest.sadb en ESTE equipo (verifica firma, instala
       # atómicamente). No pide ruta: usa la base que generó el build/refresh.
       $MAKE_CMD --no-print-directory db-update ;;
    4) # Refresca las reglas (todas las fuentes al día) en el build, firmada; luego viaja en el zip
       # (opción 1). Solo en la estación de build (internet).
       $MAKE_CMD --no-print-directory db-refresh ;;
    5) # Lista las fuentes de reglas y cuáles están habilitadas (no descarga nada).
       $MAKE_CMD --no-print-directory db-sources ;;
    0|q|exit) echo "Bye."; exit 0 ;;
    *) echo "Invalid option '$opt'. Choose 1, 2, 3, 4, 5 or 0."; continue ;;
  esac
  pause
done
