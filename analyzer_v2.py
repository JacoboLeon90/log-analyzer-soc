import re
import os
from collections import defaultdict

LOG_FILE_PATH = "access.log"
BLACKLIST_FILE = "firewall_blacklist.txt"

LOG_PATTERN = r'(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}).*?\[(?P<time>.*?)\].*?"(?P<method>\w+) (?P<url>\S+).*?" (?P<status>\d{3})'

def ejecutar_mitigacion_ips(ip_atacante, tipo_ataque):
    """
    Simula la respuesta automatizada de un sistema de prevención de intrusos (IPS).
    En un entorno real, aquí se ejecutaría un comando de sistema para modificar el firewall.
    """
    # 1. Comprobamos si la IP ya la habíamos bloqueado antes para no duplicar trabajo
    if os.path.exists(BLACKLIST_FILE):
        with open(BLACKLIST_FILE, "r", encoding="utf-8") as f:
            if ip_atacante in f.read():
                return  # Ya está bloqueada, salimos de la función

    # 2. Registramos la IP en nuestra lista negra del 'firewall'
    with open(BLACKLIST_FILE, "a", encoding="utf-8") as f:
        f.write(f"{ip_atacante}\n")

    # 3. Mostramos la acción defensiva por consola explicando el comando real bajo el capó
    print(f"\n🛡️  [ACCION DEFENSIVA IPS] -> Aplicando mitigación para {ip_atacante}")
    print(f"    [-] Razón: {tipo_ataque}")
    print(f"    [!] COMANDO SIMULADO: netsh advfirewall firewall add rule name='Bloqueo_Automático_{ip_atacante}' dir=in action=block remoteip={ip_atacante}")
    print(f"    [✓] IP {ip_atacante} añadida a {BLACKLIST_FILE} con éxito.")


def analyze_logs():
    fuerza_bruta_contador = defaultdict(int)
    escaneo_directorios_contador = defaultdict(int)

    rutas_sensibles = ["/admin", "/wp-admin", "/config.php.bak", "/secret.txt", "/database.sql", "/.env"]

    try:
        with open(LOG_FILE_PATH, "r", encoding="utf-8") as f:
            for linea in f:
                match = re.match(LOG_PATTERN, linea)
                if not match:
                    continue
                
                datos = match.groupdict()
                ip = datos["ip"]
                status = datos["status"]
                url = datos["url"]

                # Regla 1: Fuerza Bruta
                if url == "/login" and status == "401":
                    fuerza_bruta_contador[ip] += 1
                    if fuerza_bruta_contador[ip] >= 5:
                        ejecutar_mitigacion_ips(ip, "Fuerza Bruta masiva en /login")

                # Regla 2: Escaneo de Directorios
                if status == "404" or status == "403" or url in rutas_sensibles:
                    escaneo_directorios_contador[ip] += 1
                    if escaneo_directorios_contador[ip] >= 5:
                        ejecutar_mitigacion_ips(ip, "Escaneo de directorios ocultos (Reconocimiento)")

    except FileNotFoundError:
        print(f"[!] Error: No se encuentra el archivo {LOG_FILE_PATH}")

if __name__ == "__main__":
    print("=== 🛡️  INICIANDO MONITOR SOC CON RESPUESTA AUTOMATIZADA (IPS) ===")
    analyze_logs()
    print("\n=================================================================")