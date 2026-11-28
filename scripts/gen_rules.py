#!/usr/bin/env python3
"""Genera internal/rules/packs/*.yaml a partir de definiciones compactas.

Las reglas tienen texto propio (no copian CIS Benchmarks) y solo referencian el número
de control CIS. Ejecutar: python3 scripts/gen_rules.py
"""
import os

import yaml

OUT = os.path.join(os.path.dirname(__file__), "..", "internal", "rules", "packs")

SSHD = {"path": "/etc/ssh/sshd_config", "paths": ["/etc/ssh/sshd_config.d/*.conf"], "missing": "skip"}
SSHD_FIX = [
    ("Editar la configuración de SSH (también revise /etc/ssh/sshd_config.d/).", "sudo nano /etc/ssh/sshd_config", True),
]
SSHD_RELOAD = ("Validar la configuración y recargar SSH sin cortar sesiones abiertas.",
               "sudo sshd -t && (sudo systemctl reload ssh 2>/dev/null || sudo systemctl reload sshd)", True)
SSHD_VERIFY = ("Confirmar la configuración efectiva de SSH.", "sudo sshd -T | grep -iE '{key}'")


def step(desc, cmd=None, admin=True, reboot=False, notes=None):
    s = {"description": desc}
    if cmd:
        s["command"] = cmd
    if admin:
        s["requires_admin"] = True
    if reboot:
        s["requires_reboot"] = True
    if notes:
        s["notes"] = notes
    return s


def rule(id_, cis, title, sev, check, risk, rem, verify, os_family=None, distros=None):
    r = {"id": id_, "cis_ref": cis, "title": title, "severity": sev, "check": check, "risk": risk,
         "remediation": rem, "verification": {"description": verify[0], "command": verify[1]} if verify[1] else {"description": verify[0]}}
    a = {}
    if os_family:
        a["os_family"] = os_family
    if distros:
        a["distro_family"] = distros
    if a:
        r["applies_to"] = a
    return r


def linux(steps, generic=None):
    return {"linux": {"steps": steps}, "generic": {"steps": [step(generic or steps[0]["description"], admin=False)]}}


def sshd_rule(id_, cis, title, sev, pattern, expect, setting, risk, key):
    return rule(id_, cis, title, sev, dict(SSHD, type="file_regex", pattern=pattern, expect=expect), risk,
                linux([step(f"Fijar '{setting}' en /etc/ssh/sshd_config (y quitar valores contrarios en sshd_config.d).",
                             f"sudo sed -i -E 's/^#?\\s*{setting.split()[0]}\\s+.*/{setting}/' /etc/ssh/sshd_config && grep -qE '^{setting.split()[0]}\\b' /etc/ssh/sshd_config || echo '{setting}' | sudo tee -a /etc/ssh/sshd_config"),
                       step(*SSHD_RELOAD[:2])]),
                (SSHD_VERIFY[0], SSHD_VERIFY[1].format(key=key)), os_family="linux")


def sysctl_rule(id_, cis, title, sev, key, expect, risk, op=None, values=None, missing="skip"):
    chk = {"type": "sysctl", "key": key, "expect": expect, "missing": missing}
    if op:
        chk["op"] = op
    if values:
        chk["values"] = values
    val = expect if not values else values[0]
    return rule(id_, cis, title, sev, chk, risk,
                linux([step(f"Aplicar {key} = {val} en caliente.", f"sudo sysctl -w {key}={val}"),
                       step("Hacerlo persistente tras reinicios.", f"echo '{key} = {val}' | sudo tee /etc/sysctl.d/60-server-analytic.conf -a && sudo sysctl --system")]),
                ("Confirmar el valor en ejecución.", f"sysctl {key}"), os_family="linux")


def perm_rule(id_, cis, title, sev, path, mode, owner, risk, missing="skip"):
    return rule(id_, cis, title, sev, {"type": "file_perm", "path": path, "max_mode": mode, "owner": owner, "missing": missing}, risk,
                linux([step(f"Corregir dueño y permisos de {path}.", f"sudo chown {owner}:{'shadow' if 'shadow' in path and False else 'root'} {path} && sudo chmod {mode} {path}")]),
                ("Confirmar permisos.", f"stat -c '%a %U:%G %n' {path}"), os_family="linux")


def pkg_absent(id_, cis, title, sev, pkgs, risk):
    return rule(id_, cis, title, sev, {"type": "package_absent", "packages": pkgs}, risk,
                linux([step("Desinstalar el paquete inseguro (confirme antes que no se usa).", "sudo {{.Remove}} {{.Target}}")]),
                ("El paquete no debe estar instalado.", "dpkg -l {{.Target}} 2>/dev/null || rpm -q {{.Target}}"), os_family="linux")


LINUX = [
    rule("SA-HARD-LNX-001", "5.2.10", "SSH permite iniciar sesión como root", "high",
         dict(SSHD, type="file_regex", pattern=r"^\s*PermitRootLogin\s+no\s*$", expect="present"),
         "Permitir el acceso directo de root por SSH facilita ataques de fuerza bruta contra la cuenta más privilegiada y elimina la trazabilidad de quién administra.",
         linux([step("Crear o confirmar un usuario administrador con sudo antes de bloquear root.", "sudo adduser <admin> && sudo usermod -aG sudo <admin>"),
                step("Fijar 'PermitRootLogin no'.", "sudo sed -i -E 's/^#?\\s*PermitRootLogin\\s+.*/PermitRootLogin no/' /etc/ssh/sshd_config && grep -q '^PermitRootLogin no' /etc/ssh/sshd_config || echo 'PermitRootLogin no' | sudo tee -a /etc/ssh/sshd_config"),
                step(*SSHD_RELOAD[:2])]),
         ("PermitRootLogin debe ser 'no'.", "sudo sshd -T | grep -i permitrootlogin"), os_family="linux"),
    sshd_rule("SA-HARD-LNX-002", "5.2.12", "SSH permite autenticación por contraseña", "medium", r"^\s*PasswordAuthentication\s+no\s*$", "present",
              "PasswordAuthentication no", "Las contraseñas por SSH son el blanco principal de ataques de fuerza bruta automatizados; las llaves son mucho más robustas. Antes de desactivarlas, asegúrese de tener una llave configurada.", "passwordauthentication"),
    sshd_rule("SA-HARD-LNX-003", "5.2.11", "SSH permite contraseñas vacías", "high", r"^\s*PermitEmptyPasswords\s+yes", "absent",
              "PermitEmptyPasswords no", "Una cuenta sin contraseña podría iniciar sesión remotamente sin credenciales.", "permitemptypasswords"),
    sshd_rule("SA-HARD-LNX-004", "5.2.6", "SSH permite reenvío X11", "low", r"^\s*X11Forwarding\s+yes", "absent",
              "X11Forwarding no", "El reenvío X11 amplía la superficie de ataque y no se necesita en servidores.", "x11forwarding"),
    sshd_rule("SA-HARD-LNX-005", "5.2.7", "SSH sin límite bajo de intentos de autenticación", "low", r"^\s*MaxAuthTries\s+[1-4]\s*$", "present",
              "MaxAuthTries 4", "Sin un límite bajo, cada conexión permite probar muchas contraseñas o llaves.", "maxauthtries"),
    sshd_rule("SA-HARD-LNX-006", "5.2.4", "SSH acepta el protocolo 1", "high", r"^\s*Protocol\s+.*1", "absent",
              "Protocol 2", "El protocolo SSH 1 tiene fallas criptográficas graves.", "protocol"),
    sshd_rule("SA-HARD-LNX-007", "5.2.13", "SSH permite cifrados débiles", "medium", r"^\s*Ciphers\s+.*(3des|arcfour|blowfish|-cbc)", "absent",
              "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes128-ctr",
              "Los cifrados CBC, 3DES, Blowfish o RC4 permiten ataques contra la confidencialidad de la sesión.", "ciphers"),
    sshd_rule("SA-HARD-LNX-008", "5.2.14", "SSH permite MAC débiles", "low", r"^\s*MACs\s+.*(hmac-md5|hmac-sha1\b|umac-64@|hmac-ripemd)", "absent",
              "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com",
              "Los algoritmos MAC débiles reducen la integridad de la sesión.", "macs"),
    sshd_rule("SA-HARD-LNX-009", "5.2.8", "SSH permite autenticación basada en host", "medium", r"^\s*HostbasedAuthentication\s+yes", "absent",
              "HostbasedAuthentication no", "La confianza basada en host permite acceso sin credenciales del usuario.", "hostbasedauthentication"),
    sshd_rule("SA-HARD-LNX-010", "5.2.9", "SSH permite variables de entorno del usuario", "medium", r"^\s*PermitUserEnvironment\s+yes", "absent",
              "PermitUserEnvironment no", "Permite a usuarios eludir restricciones (por ejemplo con LD_PRELOAD).", "permituserenvironment"),

    rule("SA-HARD-LNX-011", "3.5.1", "No hay firewall local activo", "high",
         {"type": "service_state", "expect": "enabled", "values": ["ufw", "firewalld", "nftables", "iptables", "netfilter-persistent"]},
         "Sin firewall local, cualquier servicio que escuche en la red queda expuesto aunque no deba.",
         {"debian": {"steps": [step("Instalar y configurar ufw permitiendo primero SSH.", "sudo apt-get install -y ufw && sudo ufw allow OpenSSH"),
                               step("Activar el firewall.", "sudo ufw enable")]},
          "rhel": {"steps": [step("Instalar y activar firewalld.", "sudo {{.PkgMgr}} install -y firewalld && sudo systemctl enable --now firewalld"),
                             step("Permitir SSH y los servicios necesarios.", "sudo firewall-cmd --permanent --add-service=ssh && sudo firewall-cmd --reload")]},
          "oracle": {"steps": [step("Instalar y activar firewalld.", "sudo {{.PkgMgr}} install -y firewalld && sudo systemctl enable --now firewalld")]},
          "amazon": {"steps": [step("Instalar y activar firewalld (o usar grupos de seguridad de AWS como capa adicional).", "sudo {{.PkgMgr}} install -y firewalld && sudo systemctl enable --now firewalld")]},
          "suse": {"steps": [step("Activar firewalld.", "sudo zypper --non-interactive install firewalld && sudo systemctl enable --now firewalld")]},
          "linux": {"steps": [step("Instalar y activar nftables con una política de entrada restrictiva.", "sudo {{.Install}} nftables && sudo systemctl enable --now nftables")]},
          "generic": {"steps": [step("Active un firewall local con política de entrada restrictiva.", admin=False)]}},
         ("Algún firewall debe estar habilitado.", "sudo ufw status || sudo firewall-cmd --state || sudo nft list ruleset"), os_family="linux"),
    rule("SA-HARD-LNX-012", "4.1.1.1", "La auditoría del sistema (auditd) no está habilitada", "medium",
         {"type": "service_state", "service": "auditd", "expect": "enabled", "missing": "fail"},
         "Sin auditd no queda registro forense de cambios de privilegios, accesos a archivos sensibles ni ejecución de comandos.",
         {"debian": {"steps": [step("Instalar y habilitar auditd.", "sudo apt-get install -y auditd audispd-plugins && sudo systemctl enable --now auditd")]},
          "linux": {"steps": [step("Instalar y habilitar auditd.", "sudo {{.Install}} audit && sudo systemctl enable --now auditd")]},
          "generic": {"steps": [step("Instale y habilite auditd.", admin=False)]}},
         ("auditd debe estar activo.", "systemctl is-enabled auditd && systemctl is-active auditd"), os_family="linux"),

    sysctl_rule("SA-HARD-LNX-013", "3.1.1", "El reenvío de paquetes IP está activado", "low", "net.ipv4.ip_forward", "0",
                "Un servidor que reenvía paquetes puede usarse como router para moverse entre redes. Ignore si el equipo es un router o host de contenedores."),
    sysctl_rule("SA-HARD-LNX-014", "3.3.2", "Se aceptan redirecciones ICMP", "medium", "net.ipv4.conf.all.accept_redirects", "0",
                "Las redirecciones ICMP permiten a un atacante en la red alterar las rutas del equipo (MITM)."),
    sysctl_rule("SA-HARD-LNX-015", "3.2.2", "El equipo envía redirecciones ICMP", "low", "net.ipv4.conf.all.send_redirects", "0",
                "Solo un router debería enviar redirecciones ICMP."),
    sysctl_rule("SA-HARD-LNX-016", "3.3.1", "Se aceptan paquetes con enrutamiento de origen", "medium", "net.ipv4.conf.all.accept_source_route", "0",
                "El enrutamiento de origen permite eludir controles de red."),
    sysctl_rule("SA-HARD-LNX-017", "3.3.7", "Filtro de ruta inversa desactivado", "low", "net.ipv4.conf.all.rp_filter", "1",
                "Sin rp_filter el equipo acepta paquetes con IP de origen falsificada.", op="in", values=["1", "2"]),
    sysctl_rule("SA-HARD-LNX-018", "3.3.8", "Protección SYN cookies desactivada", "low", "net.ipv4.tcp_syncookies", "1",
                "Sin SYN cookies el equipo es más vulnerable a inundaciones SYN."),
    sysctl_rule("SA-HARD-LNX-019", "3.3.5", "Responde a ICMP de broadcast", "low", "net.ipv4.icmp_echo_ignore_broadcasts", "1",
                "Responder a broadcasts permite usar el equipo en ataques de amplificación."),
    sysctl_rule("SA-HARD-LNX-020", "3.3.9", "Se aceptan redirecciones ICMPv6", "low", "net.ipv6.conf.all.accept_redirects", "0",
                "Igual que en IPv4, las redirecciones IPv6 permiten alterar rutas."),
    sysctl_rule("SA-HARD-LNX-021", "1.5.2", "ASLR no está completamente activado", "high", "kernel.randomize_va_space", "2",
                "Sin aleatorización completa de memoria, explotar fallos de memoria es mucho más fácil."),
    sysctl_rule("SA-HARD-LNX-022", "1.5.1", "Programas setuid pueden generar volcados de memoria", "low", "fs.suid_dumpable", "0",
                "Los volcados de procesos privilegiados pueden contener secretos."),
    sysctl_rule("SA-HARD-LNX-023", "", "dmesg legible por cualquier usuario", "low", "kernel.dmesg_restrict", "1",
                "Los mensajes del kernel filtran direcciones e información útil para exploits locales."),
    sysctl_rule("SA-HARD-LNX-024", "", "Direcciones del kernel expuestas", "low", "kernel.kptr_restrict", "1",
                "Exponer punteros del kernel facilita eludir KASLR.", op="ge"),
    sysctl_rule("SA-HARD-LNX-025", "", "Protección de enlaces simbólicos desactivada", "medium", "fs.protected_symlinks", "1",
                "Sin esta protección son posibles ataques de enlaces simbólicos en directorios compartidos como /tmp."),
    sysctl_rule("SA-HARD-LNX-026", "", "Protección de enlaces duros desactivada", "medium", "fs.protected_hardlinks", "1",
                "Sin esta protección un usuario puede crear enlaces a archivos privilegiados."),

    rule("SA-HARD-LNX-027", "1.1.2", "/tmp sin opciones nodev, nosuid y noexec", "low",
         {"type": "mount_option", "mount": "/tmp", "options": ["nodev", "nosuid", "noexec"], "missing": "fail"},
         "Un /tmp que permite ejecutar binarios o setuid es el lugar favorito para dejar y lanzar malware.",
         linux([step("Montar /tmp como tmpfs con opciones seguras (systemd).", "sudo systemctl enable tmp.mount 2>/dev/null; echo 'tmpfs /tmp tmpfs defaults,rw,nosuid,nodev,noexec,relatime 0 0' | sudo tee -a /etc/fstab"),
                step("Remontar sin reiniciar.", "sudo mount -o remount,nodev,nosuid,noexec /tmp", notes="Algunas herramientas de instalación necesitan exec en /tmp: pruébelo antes en un entorno de staging.")]),
         ("Confirmar las opciones de montaje.", "findmnt -no OPTIONS /tmp"), os_family="linux"),
    rule("SA-HARD-LNX-028", "1.1.8", "/dev/shm sin opciones nodev, nosuid y noexec", "low",
         {"type": "mount_option", "mount": "/dev/shm", "options": ["nodev", "nosuid", "noexec"]},
         "La memoria compartida ejecutable permite ejecutar malware sin tocar el disco.",
         linux([step("Agregar opciones seguras a /dev/shm en fstab y remontar.", "echo 'tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0' | sudo tee -a /etc/fstab && sudo mount -o remount,nodev,nosuid,noexec /dev/shm")]),
         ("Confirmar las opciones de montaje.", "findmnt -no OPTIONS /dev/shm"), os_family="linux"),

    pkg_absent("SA-HARD-LNX-029", "2.2.18", "Servidor Telnet instalado", "high", ["telnetd", "telnet-server", "inetutils-telnetd", "telnetd-ssl"],
               "Telnet transmite credenciales en texto plano."),
    pkg_absent("SA-HARD-LNX-030", "2.3.2", "Servicios rsh/rlogin instalados", "high", ["rsh-server", "rsh-redone-server", "rlogin"],
               "rsh y rlogin no cifran y confían en la dirección de origen."),
    pkg_absent("SA-HARD-LNX-031", "2.2.9", "Servidor TFTP instalado", "medium", ["tftpd", "tftp-server", "tftpd-hpa", "atftpd"],
               "TFTP no tiene autenticación."),
    pkg_absent("SA-HARD-LNX-032", "2.1.1", "Superservidor inetd/xinetd instalado", "medium", ["xinetd", "openbsd-inetd", "inetutils-inetd"],
               "inetd/xinetd suele activar servicios heredados inseguros."),
    pkg_absent("SA-HARD-LNX-033", "2.3.1", "Servicios NIS instalados", "medium", ["nis", "ypserv", "ypbind"],
               "NIS distribuye información de cuentas sin cifrar."),
    pkg_absent("SA-HARD-LNX-034", "2.2.8", "Servidor FTP instalado", "medium", ["vsftpd", "proftpd-basic", "proftpd", "pure-ftpd"],
               "FTP transmite credenciales y datos en texto plano; use SFTP."),
    pkg_absent("SA-HARD-LNX-035", "2.3.3", "Servicio talk instalado", "low", ["talkd", "talk-server", "inetutils-talkd"],
               "talk es un servicio heredado sin cifrado."),
    rule("SA-HARD-LNX-036", "2.2.3", "Avahi (mDNS) habilitado", "low", {"type": "service_state", "service": "avahi-daemon", "expect": "disabled"},
         "Avahi anuncia servicios en la red local; no se necesita en servidores.",
         linux([step("Deshabilitar Avahi.", "sudo systemctl disable --now avahi-daemon.socket avahi-daemon.service")]),
         ("Avahi debe estar deshabilitado.", "systemctl is-enabled avahi-daemon"), os_family="linux"),
    rule("SA-HARD-LNX-037", "2.2.4", "Servidor de impresión CUPS habilitado", "low", {"type": "service_state", "service": "cups", "expect": "disabled"},
         "CUPS no se necesita en servidores y ha tenido vulnerabilidades remotas.",
         linux([step("Deshabilitar CUPS.", "sudo systemctl disable --now cups.socket cups.service cups-browsed.service")]),
         ("CUPS debe estar deshabilitado.", "systemctl is-enabled cups"), os_family="linux"),

    perm_rule("SA-HARD-LNX-038", "6.1.2", "/etc/passwd con permisos inseguros", "medium", "/etc/passwd", "0644", "root",
              "Si /etc/passwd es modificable por otros usuarios, pueden crearse cuentas privilegiadas."),
    perm_rule("SA-HARD-LNX-039", "6.1.4", "/etc/shadow con permisos inseguros", "high", "/etc/shadow", "0640", "root",
              "/etc/shadow contiene los hashes de contraseñas: si es legible permite crackearlas sin conexión."),
    perm_rule("SA-HARD-LNX-040", "6.1.6", "/etc/group con permisos inseguros", "medium", "/etc/group", "0644", "root",
              "Si /etc/group es modificable, un usuario puede agregarse a grupos privilegiados."),
    perm_rule("SA-HARD-LNX-041", "6.1.8", "/etc/gshadow con permisos inseguros", "medium", "/etc/gshadow", "0640", "root",
              "/etc/gshadow contiene contraseñas de grupos."),
    perm_rule("SA-HARD-LNX-042", "5.2.1", "sshd_config con permisos inseguros", "medium", "/etc/ssh/sshd_config", "0600", "root",
              "La configuración de SSH no debe ser legible ni modificable por otros usuarios."),
    perm_rule("SA-HARD-LNX-043", "5.1.2", "/etc/crontab con permisos inseguros", "low", "/etc/crontab", "0600", "root",
              "Un crontab de sistema legible o modificable facilita la persistencia de un atacante."),
    perm_rule("SA-HARD-LNX-044", "1.4.1", "Configuración del gestor de arranque con permisos inseguros", "low", "/boot/grub/grub.cfg", "0600", "root",
              "La configuración de GRUB puede revelar parámetros y, si es modificable, permitir arrancar sin seguridad."),

    rule("SA-HARD-LNX-045", "5.5.1.1", "Las contraseñas no caducan (PASS_MAX_DAYS > 365)", "low",
         {"type": "file_regex", "path": "/etc/login.defs", "pattern": r"^\s*PASS_MAX_DAYS\s+([1-9]|[1-9][0-9]|[12][0-9][0-9]|3[0-5][0-9]|36[0-5])\s*$", "expect": "present", "missing": "skip"},
         "Contraseñas que nunca caducan aumentan el impacto de credenciales filtradas.",
         linux([step("Fijar PASS_MAX_DAYS en /etc/login.defs (aplica a cuentas nuevas).", "sudo sed -i -E 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS 365/' /etc/login.defs"),
                step("Aplicarlo a las cuentas existentes.", "sudo chage --maxdays 365 <usuario>")]),
         ("Confirmar el valor.", "grep ^PASS_MAX_DAYS /etc/login.defs"), os_family="linux"),
    rule("SA-HARD-LNX-046", "5.5.4", "UMASK por defecto permisiva", "low",
         {"type": "file_regex", "path": "/etc/login.defs", "pattern": r"^\s*UMASK\s+0?[0-7]?[2-7][7]\s*$", "expect": "present", "missing": "skip"},
         "Una umask permisiva crea archivos legibles por todos los usuarios.",
         linux([step("Fijar UMASK 027 en /etc/login.defs.", "sudo sed -i -E 's/^UMASK.*/UMASK 027/' /etc/login.defs")]),
         ("Confirmar el valor.", "grep ^UMASK /etc/login.defs"), os_family="linux"),
    rule("SA-HARD-LNX-047", "1.5.1", "Volcados de memoria (core dumps) no restringidos", "low",
         {"type": "file_regex", "path": "/etc/security/limits.conf", "paths": ["/etc/security/limits.d/*.conf"], "pattern": r"^\s*\*\s+hard\s+core\s+0\s*$", "expect": "present", "missing": "skip"},
         "Los volcados de memoria pueden contener contraseñas y llaves.",
         linux([step("Restringir core dumps para todos los usuarios.", "echo '* hard core 0' | sudo tee /etc/security/limits.d/60-server-analytic.conf")]),
         ("Confirmar el límite.", "grep -r 'hard core' /etc/security/limits.conf /etc/security/limits.d/"), os_family="linux"),
    rule("SA-HARD-LNX-048", "2.1.1.1", "No hay sincronización horaria activa", "low",
         {"type": "service_state", "expect": "enabled", "values": ["chrony", "chronyd", "systemd-timesyncd", "ntp", "ntpd"]},
         "Sin hora sincronizada, los registros pierden valor forense y fallan validaciones de certificados.",
         {"debian": {"steps": [step("Instalar y habilitar chrony.", "sudo apt-get install -y chrony && sudo systemctl enable --now chrony")]},
          "linux": {"steps": [step("Instalar y habilitar chrony.", "sudo {{.Install}} chrony && sudo systemctl enable --now chronyd")]},
          "generic": {"steps": [step("Habilite un servicio de sincronización horaria.", admin=False)]}},
         ("Confirmar la sincronización.", "timedatectl status | grep -i synchronized"), os_family="linux"),
]

DISTRO = [
    rule("SA-HARD-DEB-001", "1.9", "Actualizaciones de seguridad automáticas no instaladas", "medium",
         {"type": "package_present", "packages": ["unattended-upgrades"]},
         "Sin actualizaciones automáticas de seguridad, los parches críticos dependen de que alguien los aplique a mano.",
         {"debian": {"steps": [step("Instalar y activar unattended-upgrades.", "sudo apt-get install -y unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades")]},
          "generic": {"steps": [step("Active las actualizaciones automáticas de seguridad.", admin=False)]}},
         ("El paquete debe estar instalado y activo.", "systemctl status unattended-upgrades"), os_family="linux", distros=["debian"]),
    rule("SA-HARD-DEB-002", "1.6.1.2", "AppArmor no está activo", "medium",
         {"type": "file_regex", "path": "/sys/module/apparmor/parameters/enabled", "pattern": r"^Y", "expect": "present", "missing": "fail"},
         "AppArmor confina servicios y limita el daño si uno es comprometido.",
         {"debian": {"steps": [step("Instalar AppArmor y activarlo en el arranque.", "sudo apt-get install -y apparmor apparmor-utils && sudo systemctl enable --now apparmor", reboot=True)]},
          "suse": {"steps": [step("Instalar y activar AppArmor.", "sudo zypper --non-interactive install apparmor-parser && sudo systemctl enable --now apparmor", reboot=True)]},
          "generic": {"steps": [step("Active un sistema de control de acceso obligatorio (AppArmor/SELinux).", admin=False)]}},
         ("AppArmor debe estar activo.", "sudo aa-status"), os_family="linux", distros=["debian", "suse"]),
    rule("SA-HARD-RHL-001", "1.6.1.3", "SELinux no está en modo enforcing", "medium",
         {"type": "file_regex", "path": "/etc/selinux/config", "pattern": r"^\s*SELINUX\s*=\s*enforcing\s*$", "expect": "present", "missing": "fail"},
         "SELinux en modo permisivo o desactivado no impide que un servicio comprometido acceda a todo el sistema.",
         {"rhel": {"steps": [step("Configurar SELINUX=enforcing.", "sudo sed -i -E 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config", reboot=True,
                                   notes="Si estaba desactivado, primero páselo a permissive, revise denegaciones (ausearch -m avc) y luego a enforcing.")]},
          "oracle": {"steps": [step("Configurar SELINUX=enforcing.", "sudo sed -i -E 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config", reboot=True)]},
          "amazon": {"steps": [step("Configurar SELINUX=enforcing.", "sudo sed -i -E 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config", reboot=True)]},
          "generic": {"steps": [step("Active SELinux en modo enforcing.", admin=False)]}},
         ("Confirmar el modo.", "getenforce"), os_family="linux", distros=["rhel", "oracle", "amazon"]),
    rule("SA-HARD-RHL-002", "1.2.3", "Verificación GPG de paquetes desactivada", "high",
         {"type": "file_regex", "path": "/etc/dnf/dnf.conf", "paths": ["/etc/yum.conf", "/etc/yum.repos.d/*.repo"], "pattern": r"^\s*gpgcheck\s*=\s*0", "expect": "absent", "missing": "skip"},
         "Sin verificación de firmas, un repositorio comprometido o un MITM puede instalar paquetes maliciosos.",
         {"rhel": {"steps": [step("Activar gpgcheck=1 en la configuración y en todos los repositorios.", "sudo sed -i -E 's/^\\s*gpgcheck\\s*=\\s*0/gpgcheck=1/' /etc/dnf/dnf.conf /etc/yum.conf /etc/yum.repos.d/*.repo 2>/dev/null")]},
          "oracle": {"steps": [step("Activar gpgcheck=1.", "sudo sed -i -E 's/^\\s*gpgcheck\\s*=\\s*0/gpgcheck=1/' /etc/yum.conf /etc/yum.repos.d/*.repo")]},
          "amazon": {"steps": [step("Activar gpgcheck=1.", "sudo sed -i -E 's/^\\s*gpgcheck\\s*=\\s*0/gpgcheck=1/' /etc/yum.conf /etc/yum.repos.d/*.repo")]},
          "generic": {"steps": [step("Active la verificación de firmas de paquetes.", admin=False)]}},
         ("No debe haber gpgcheck=0.", "grep -rn 'gpgcheck *= *0' /etc/dnf /etc/yum.conf /etc/yum.repos.d"), os_family="linux", distros=["rhel", "oracle", "amazon"]),
    rule("SA-HARD-RHL-003", "1.9", "Actualizaciones automáticas no instaladas", "low",
         {"type": "package_present", "packages": ["dnf-automatic", "yum-cron"]},
         "Sin actualizaciones automáticas, los parches críticos dependen de la aplicación manual.",
         {"rhel": {"steps": [step("Instalar y activar dnf-automatic (solo seguridad).", "sudo {{.PkgMgr}} install -y dnf-automatic && sudo sed -i 's/^upgrade_type.*/upgrade_type = security/' /etc/dnf/automatic.conf && sudo systemctl enable --now dnf-automatic.timer")]},
          "oracle": {"steps": [step("Instalar dnf-automatic o yum-cron.", "sudo {{.PkgMgr}} install -y dnf-automatic || sudo yum install -y yum-cron")]},
          "amazon": {"steps": [step("Instalar dnf-automatic o yum-cron.", "sudo {{.PkgMgr}} install -y dnf-automatic || sudo yum install -y yum-cron")]},
          "generic": {"steps": [step("Active las actualizaciones automáticas.", admin=False)]}},
         ("Confirmar el temporizador.", "systemctl list-timers | grep -E 'dnf-automatic|yum-cron'"), os_family="linux", distros=["rhel", "oracle", "amazon"]),
    rule("SA-HARD-SUS-001", "1.2.2", "Verificación GPG de zypper desactivada", "high",
         {"type": "file_regex", "path": "/etc/zypp/zypp.conf", "paths": ["/etc/zypp/repos.d/*.repo"], "pattern": r"^\s*(pkg_)?gpgcheck\s*=\s*(off|0|no)", "expect": "absent", "missing": "skip"},
         "Sin verificación de firmas, un repositorio comprometido puede instalar paquetes maliciosos.",
         {"suse": {"steps": [step("Activar gpgcheck en zypp.conf y en los repositorios.", "sudo sed -i -E 's/^\\s*(pkg_)?gpgcheck\\s*=.*/\\1gpgcheck = on/' /etc/zypp/zypp.conf /etc/zypp/repos.d/*.repo")]},
          "generic": {"steps": [step("Active la verificación de firmas de paquetes.", admin=False)]}},
         ("No debe haber gpgcheck desactivado.", "grep -rn gpgcheck /etc/zypp"), os_family="linux", distros=["suse"]),
    rule("SA-HARD-ALP-001", "", "Repositorios de apk sin HTTPS", "medium",
         {"type": "file_regex", "path": "/etc/apk/repositories", "pattern": r"^\s*http://", "expect": "absent", "missing": "skip"},
         "Descargar paquetes por HTTP permite manipularlos en tránsito (aunque apk verifica firmas, se expone a degradación y fuga de metadatos).",
         {"alpine": {"steps": [step("Cambiar los repositorios a HTTPS.", "sudo sed -i 's#^http://#https://#' /etc/apk/repositories && sudo apk update")]},
          "generic": {"steps": [step("Use repositorios HTTPS.", admin=False)]}},
         ("Confirmar los repositorios.", "cat /etc/apk/repositories"), os_family="linux", distros=["alpine"]),
]


def win(id_, cis, title, sev, check, risk, steps, verify):
    return rule(id_, cis, title, sev, check, risk,
                {"windows": {"steps": steps}, "generic": {"steps": [step(steps[0]["description"], admin=False)]}},
                verify, os_family="windows")


def reg(key, name, expect, op=None, missing="fail", values=None):
    c = {"type": "registry_value", "key": key, "name": name, "expect": expect, "missing": missing}
    if op:
        c["op"] = op
    if values:
        c["values"] = values
    return c


LSA = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa"
SRV = r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
POL = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
WINDOWS = [
    win("SA-HARD-WIN-001", "18.4.3", "SMBv1 habilitado", "high", reg(SRV, "SMB1", "0", missing="pass"),
        "SMBv1 es el protocolo explotado por WannaCry/NotPetya (EternalBlue).",
        [step("Deshabilitar SMBv1 en el servidor.", "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"),
         step("Quitar la característica SMB1.", "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart", reboot=True)],
        ("SMB1 debe estar deshabilitado.", "Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol")),
    win("SA-HARD-WIN-002", "18.10.57.3.9.4", "RDP sin autenticación a nivel de red (NLA)", "high",
        reg(r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication", "1", missing="pass"),
        "Sin NLA, el servicio RDP expone la pantalla de inicio de sesión y vulnerabilidades previas a la autenticación (p.ej. BlueKeep).",
        [step("Exigir NLA para RDP.", "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication -Value 1")],
        ("UserAuthentication debe ser 1.", "Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' | Select UserAuthentication")),
    win("SA-HARD-WIN-003", "18.6.4.4", "Resolución de nombres LLMNR habilitada", "medium",
        reg(r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast", "0"),
        "LLMNR permite a un atacante en la red capturar hashes NTLM con herramientas como Responder.",
        [step("Deshabilitar LLMNR por directiva.", "New-Item 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' -Force | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' -Name EnableMulticast -Value 0 -Type DWord")],
        ("EnableMulticast debe ser 0.", "Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient'")),
    win("SA-HARD-WIN-004", "2.3.17.6", "Control de cuentas de usuario (UAC) desactivado", "high", reg(POL, "EnableLUA", "1", missing="pass"),
        "Sin UAC todos los procesos de administradores corren con privilegios completos.",
        [step("Activar UAC.", "Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA -Value 1", reboot=True)],
        ("EnableLUA debe ser 1.", "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' | Select EnableLUA")),
    win("SA-HARD-WIN-005", "2.3.17.2", "UAC eleva sin pedir consentimiento a administradores", "medium",
        reg(POL, "ConsentPromptBehaviorAdmin", "", op="in", values=["1", "2", "5"], missing="pass"),
        "Elevar sin confirmación permite a malware obtener privilegios en silencio.",
        [step("Pedir consentimiento en el escritorio seguro.", "Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name ConsentPromptBehaviorAdmin -Value 2")],
        ("Confirmar el valor.", "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' | Select ConsentPromptBehaviorAdmin")),
    win("SA-HARD-WIN-006", "9.1.1", "Firewall de Windows desactivado en algún perfil", "high",
        {"type": "command_output", "command": "netsh-fw", "args": ["advfirewall", "show", "allprofiles", "state"], "pattern": r"(State|Estado)\s+(OFF|DESACTIVADO|Inactivo)", "expect": "absent", "missing": "skip"},
        "Un perfil sin firewall expone todos los servicios del equipo en esa red.",
        [step("Activar el firewall en los tres perfiles.", "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True")],
        ("Los tres perfiles deben estar activos.", "Get-NetFirewallProfile | Select Name,Enabled")),
    win("SA-HARD-WIN-007", "18.10.43.10.2", "Protección en tiempo real de Defender desactivada", "high",
        reg(r"HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring", "1", op="ne", missing="pass"),
        "Sin protección en tiempo real el malware puede ejecutarse sin ser detectado.",
        [step("Activar la protección en tiempo real.", "Set-MpPreference -DisableRealtimeMonitoring $false"),
         step("Actualizar firmas y ejecutar un análisis rápido.", "Update-MpSignature; Start-MpScan -ScanType QuickScan")],
        ("La protección debe estar activa.", "Get-MpComputerStatus | Select RealTimeProtectionEnabled,AntivirusSignatureLastUpdated")),
    win("SA-HARD-WIN-008", "18.10.8.3", "Ejecución automática (AutoRun) habilitada", "low",
        reg(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun", "255"),
        "AutoRun permite que medios extraíbles ejecuten código al conectarse.",
        [step("Desactivar AutoRun en todas las unidades.", "New-Item 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer' -Force | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer' -Name NoDriveTypeAutoRun -Value 255 -Type DWord")],
        ("NoDriveTypeAutoRun debe ser 255.", "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer'")),
    win("SA-HARD-WIN-009", "18.4.8", "WDigest guarda credenciales en memoria", "high",
        reg(r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential", "0", missing="pass"),
        "Con WDigest activo las contraseñas quedan en texto plano en memoria y herramientas como Mimikatz las extraen.",
        [step("Desactivar WDigest.", "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest' -Name UseLogonCredential -Value 0 -Type DWord")],
        ("UseLogonCredential debe ser 0.", "Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest'")),
    win("SA-HARD-WIN-010", "2.3.11.6", "Se almacenan hashes LM", "medium", reg(LSA, "NoLMHash", "1", missing="pass"),
        "Los hashes LM se rompen en segundos.",
        [step("Impedir el almacenamiento de hashes LM.", "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name NoLMHash -Value 1 -Type DWord"),
         step("Cambiar las contraseñas existentes para eliminar los hashes LM ya guardados.")],
        ("NoLMHash debe ser 1.", "Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' | Select NoLMHash")),
    win("SA-HARD-WIN-011", "2.3.11.7", "Se permite autenticación NTLMv1/LM", "medium", reg(LSA, "LmCompatibilityLevel", "5", op="ge"),
        "NTLMv1 y LM permiten capturar y romper credenciales en la red.",
        [step("Aceptar solo NTLMv2.", "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name LmCompatibilityLevel -Value 5 -Type DWord", notes="Verifique compatibilidad con equipos muy antiguos antes de aplicarlo.")],
        ("LmCompatibilityLevel debe ser 5.", "Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' | Select LmCompatibilityLevel")),
    win("SA-HARD-WIN-012", "2.3.10.2", "Acceso anónimo a enumeración de cuentas permitido", "medium", reg(LSA, "RestrictAnonymous", "1", op="ge"),
        "La enumeración anónima revela usuarios y recursos compartidos a cualquiera en la red.",
        [step("Restringir el acceso anónimo.", "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name RestrictAnonymous -Value 1 -Type DWord")],
        ("RestrictAnonymous debe ser >= 1.", "Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' | Select RestrictAnonymous")),
    win("SA-HARD-WIN-013", "2.3.9.2", "El servidor SMB no exige firma", "medium", reg(SRV, "RequireSecuritySignature", "1"),
        "Sin firma SMB es posible el relay NTLM y la manipulación de tráfico SMB.",
        [step("Exigir firma SMB en el servidor.", "Set-SmbServerConfiguration -RequireSecuritySignature $true -Force")],
        ("RequireSecuritySignature debe ser True.", "Get-SmbServerConfiguration | Select RequireSecuritySignature")),
    win("SA-HARD-WIN-014", "18.10.40.1", "PowerShell 2.0 presente", "low",
        reg(r"HKLM\SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine", "PowerShellVersion", "2.0", op="ne", missing="pass"),
        "PowerShell 2.0 no tiene registro de scripts ni AMSI: los atacantes lo usan para evadir detección.",
        [step("Quitar PowerShell 2.0.", "Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -NoRestart")],
        ("La característica debe estar deshabilitada.", "Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2")),
    win("SA-HARD-WIN-015", "17.5.1", "No se auditan los inicios de sesión", "medium",
        {"type": "command_output", "command": "auditpol", "args": ["/get", "/category:*"], "pattern": r"^\s*(Logon|Inicio de sesión)\s+(No Auditing|Sin auditoría)", "expect": "absent", "missing": "skip"},
        "Sin auditoría de inicios de sesión no hay rastro de accesos ni de fuerza bruta.",
        [step("Auditar éxitos y fallos de inicio de sesión.", "auditpol /set /subcategory:\"Logon\" /success:enable /failure:enable")],
        ("La subcategoría Logon debe auditar éxito y error.", "auditpol /get /subcategory:\"Logon\"")),
    win("SA-HARD-WIN-016", "", "Unidad del sistema sin cifrado BitLocker", "medium",
        {"type": "command_output", "command": "manage-bde", "args": ["-status", "C:"], "pattern": r"(Protection Status|Estado de protección):\s+(Protection On|Protección activada)", "expect": "present", "missing": "skip"},
        "Sin cifrado, el robo o la copia del disco expone todos los datos y credenciales en caché.",
        [step("Activar BitLocker en la unidad del sistema (requiere TPM o contraseña de arranque).", "Enable-BitLocker -MountPoint 'C:' -EncryptionMethod XtsAes256 -TpmProtector", reboot=True,
              notes="Guarde la clave de recuperación en un lugar seguro antes de cifrar.")],
        ("La protección debe estar activada.", "manage-bde -status C:")),
    win("SA-HARD-WIN-017", "5.27", "Servicio Registro remoto habilitado", "low",
        reg(r"HKLM\SYSTEM\CurrentControlSet\Services\RemoteRegistry", "Start", "4", missing="pass"),
        "El registro remoto permite consultar y modificar el registro desde la red.",
        [step("Deshabilitar el servicio Registro remoto.", "Stop-Service RemoteRegistry -Force; Set-Service RemoteRegistry -StartupType Disabled")],
        ("El servicio debe estar deshabilitado.", "Get-Service RemoteRegistry | Select Status,StartType")),
    win("SA-HARD-WIN-018", "5.29", "Servicio de cola de impresión activo", "low",
        reg(r"HKLM\SYSTEM\CurrentControlSet\Services\Spooler", "Start", "4", missing="pass"),
        "El servicio de impresión ha tenido vulnerabilidades críticas (PrintNightmare) y no se necesita en la mayoría de servidores.",
        [step("Deshabilitar la cola de impresión si el servidor no imprime.", "Stop-Service Spooler -Force; Set-Service Spooler -StartupType Disabled")],
        ("El servicio debe estar deshabilitado.", "Get-Service Spooler | Select Status,StartType")),
    win("SA-HARD-WIN-019", "", "TLS 1.0 habilitado en el servidor", "medium",
        reg(r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server", "Enabled", "0"),
        "TLS 1.0 es obsoleto y vulnerable a ataques criptográficos.",
        [step("Deshabilitar TLS 1.0 (servidor).", "New-Item 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Server' -Force | Out-Null; Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Server' -Name Enabled -Value 0 -Type DWord", reboot=True,
              notes="Verifique que clientes y aplicaciones soporten TLS 1.2+ antes de aplicarlo.")],
        ("Enabled debe ser 0.", "Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Server'")),
    win("SA-HARD-WIN-020", "", "SSL 3.0 habilitado en el servidor", "medium",
        reg(r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Server", "Enabled", "0", missing="pass"),
        "SSL 3.0 es vulnerable a POODLE.",
        [step("Deshabilitar SSL 3.0.", "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\SSL 3.0\\Server' -Name Enabled -Value 0 -Type DWord", reboot=True)],
        ("Enabled debe ser 0.", "Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\SSL 3.0\\Server'")),
    win("SA-HARD-WIN-021", "18.10.93.2.1", "Actualizaciones automáticas deshabilitadas por directiva", "medium",
        reg(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "NoAutoUpdate", "1", op="ne", missing="pass"),
        "Con las actualizaciones deshabilitadas los parches de seguridad no se instalan.",
        [step("Quitar la directiva que deshabilita las actualizaciones.", "Remove-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU' -Name NoAutoUpdate")],
        ("NoAutoUpdate no debe ser 1.", "Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU'")),
    win("SA-HARD-WIN-022", "18.4.7", "LSA sin protección (RunAsPPL)", "low", reg(LSA, "RunAsPPL", "1"),
        "Sin protección de LSA, herramientas de volcado de credenciales pueden leer la memoria de lsass.",
        [step("Activar la protección de LSA.", "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name RunAsPPL -Value 1 -Type DWord", reboot=True,
              notes="Pruebe primero: drivers o plugins de LSA no firmados dejarán de cargarse.")],
        ("RunAsPPL debe ser 1.", "Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' | Select RunAsPPL")),
    win("SA-HARD-WIN-023", "2.3.8.1", "El cliente SMB no exige firma", "low",
        reg(r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters", "RequireSecuritySignature", "1"),
        "Sin firma en el cliente SMB, sus conexiones pueden manipularse o retransmitirse.",
        [step("Exigir firma en el cliente SMB.", "Set-SmbClientConfiguration -RequireSecuritySignature $true -Force")],
        ("RequireSecuritySignature debe ser True.", "Get-SmbClientConfiguration | Select RequireSecuritySignature")),
]


def mac(id_, cis, title, sev, check, risk, steps, verify):
    return rule(id_, cis, title, sev, check, risk,
                {"darwin": {"steps": steps}, "generic": {"steps": [step(steps[0]["description"], admin=False)]}},
                verify, os_family="darwin")


SWU = "/Library/Preferences/com.apple.SoftwareUpdate.plist"
MACOS = [
    mac("SA-HARD-MAC-001", "5.1.2", "Protección de integridad del sistema (SIP) desactivada", "high",
        {"type": "command_output", "command": "csrutil", "args": ["status"], "pattern": r"status:\s+enabled", "expect": "present", "missing": "skip"},
        "Sin SIP, malware con root puede modificar el sistema operativo y ocultarse.",
        [step("Reactivar SIP desde el modo de recuperación (arranque con Cmd+R o botón de encendido en Apple Silicon).", "csrutil enable", reboot=True)],
        ("SIP debe estar habilitado.", "csrutil status")),
    mac("SA-HARD-MAC-002", "2.6.4", "Gatekeeper desactivado", "high",
        {"type": "command_output", "command": "spctl", "args": ["--status"], "pattern": r"assessments enabled", "expect": "present", "missing": "skip"},
        "Sin Gatekeeper se pueden ejecutar aplicaciones sin firma ni notarización.",
        [step("Activar Gatekeeper.", "sudo spctl --master-enable")],
        ("Las evaluaciones deben estar activadas.", "spctl --status")),
    mac("SA-HARD-MAC-003", "2.6.5", "FileVault desactivado", "high",
        {"type": "command_output", "command": "fdesetup", "args": ["status"], "pattern": r"FileVault is On", "expect": "present", "missing": "skip"},
        "Sin cifrado de disco, el robo del equipo expone todos los datos.",
        [step("Activar FileVault y guardar la clave de recuperación.", "sudo fdesetup enable")],
        ("FileVault debe estar activo.", "fdesetup status")),
    mac("SA-HARD-MAC-004", "2.6.3", "Firewall de aplicaciones desactivado", "medium",
        {"type": "command_output", "command": "socketfilterfw", "args": ["--getglobalstate"], "pattern": r"enabled", "expect": "present", "missing": "skip"},
        "Sin firewall, cualquier servicio que escuche queda expuesto en la red.",
        [step("Activar el firewall de aplicaciones.", "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on")],
        ("El firewall debe estar activo.", "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate")),
    mac("SA-HARD-MAC-005", "2.3.3.5", "Inicio de sesión remoto (SSH) activado", "low",
        {"type": "command_output", "command": "systemsetup-remotelogin", "args": ["-getremotelogin"], "pattern": r"Remote Login:\s+On", "expect": "absent", "missing": "skip"},
        "SSH activo amplía la superficie de ataque si no se necesita.",
        [step("Desactivar el inicio de sesión remoto si no se usa.", "sudo systemsetup -setremotelogin off")],
        ("Remote Login debe estar desactivado.", "sudo systemsetup -getremotelogin")),
    mac("SA-HARD-MAC-006", "1.2", "Búsqueda automática de actualizaciones desactivada", "medium",
        {"type": "plist_value", "path": SWU, "key": "AutomaticCheckEnabled", "expect": "1", "missing": "fail"},
        "Sin búsqueda automática, los parches de seguridad no se descubren a tiempo.",
        [step("Activar la búsqueda automática de actualizaciones.", "sudo defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled -bool true")],
        ("AutomaticCheckEnabled debe ser 1.", "defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled")),
    mac("SA-HARD-MAC-007", "1.5", "Actualizaciones críticas de seguridad no se instalan automáticamente", "medium",
        {"type": "plist_value", "path": SWU, "key": "CriticalUpdateInstall", "expect": "1", "missing": "fail"},
        "Las respuestas rápidas de seguridad y los archivos de datos del sistema no se aplicarían.",
        [step("Activar la instalación automática de actualizaciones críticas.", "sudo defaults write /Library/Preferences/com.apple.SoftwareUpdate CriticalUpdateInstall -bool true")],
        ("CriticalUpdateInstall debe ser 1.", "defaults read /Library/Preferences/com.apple.SoftwareUpdate CriticalUpdateInstall")),
    mac("SA-HARD-MAC-008", "1.4", "Actualizaciones de macOS no se instalan automáticamente", "low",
        {"type": "plist_value", "path": SWU, "key": "AutomaticallyInstallMacOSUpdates", "expect": "1", "missing": "fail"},
        "Sin instalación automática, las correcciones del sistema dependen de la acción manual.",
        [step("Activar la instalación automática de actualizaciones de macOS.", "sudo defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticallyInstallMacOSUpdates -bool true")],
        ("El valor debe ser 1.", "defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticallyInstallMacOSUpdates")),
    mac("SA-HARD-MAC-009", "2.6.3.2", "Modo sigiloso del firewall desactivado", "low",
        {"type": "plist_value", "path": "/Library/Preferences/com.apple.alf.plist", "key": "stealthenabled", "expect": "1", "missing": "skip"},
        "Sin modo sigiloso el equipo responde a sondeos de red, facilitando su descubrimiento.",
        [step("Activar el modo sigiloso.", "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode on")],
        ("El modo sigiloso debe estar activo.", "/usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode")),
]


class _Dumper(yaml.SafeDumper):
    pass


def _str(dumper, data):
    if "\n" in data:
        return dumper.represent_scalar("tag:yaml.org,2002:str", data, style="|")
    return dumper.represent_scalar("tag:yaml.org,2002:str", data)


_Dumper.add_representer(str, _str)


def dump(name, rules):
    path = os.path.join(OUT, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write("# Generado por scripts/gen_rules.py: no editar a mano.\n")
        yaml.dump(rules, f, Dumper=_Dumper, allow_unicode=True, sort_keys=False, width=1000)
    print(f"{path}: {len(rules)} reglas")


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    dump("linux-common.yaml", LINUX)
    dump("distros.yaml", DISTRO)
    dump("windows.yaml", WINDOWS)
    dump("macos.yaml", MACOS)
