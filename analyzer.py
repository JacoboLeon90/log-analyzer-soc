import re
from collections import defaultdict

LOG_FILE_PATH = "access.log"

LOG_PATTERN = r'(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}).*?\[(?P<time>.*?)\].*?"(?P<method>\w+) (?P<url>\S+).*?" (?P<status>\d{3})'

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

                if url == "/login" and status == "401":
                    fuerza_bruta_contador[ip] += 1

                if status == "404" or status == "403" or url in rutas_sensibles:
                    escaneo_directorios_contador[ip] += 1

        print("=== 🛡️ REPORTE DEL ANALIZADOR SOC ===")
        print("\n[+] Evaluando alertas de Fuerza Bruta...")
        for ip, intentos in fuerza_bruta_contador.items():
            if intentos >= 5:
                print(f"🚨 [ALERTA MÁXIMA] IP: {ip} detectada haciendo Fuerza Bruta. Intentos fallidos: {intentos}")

        print("\n[+] Evaluando alertas de Escaneo de Directorios...")
        for ip, intentos in escaneo_directorios_contador.items():
            if intentos >= 5:
                print(f"⚠️  [AVISO DE SEGURIDAD] IP: {ip} detectada buscando archivos ocultos/sensibles. Peticiones: {intentos}")
        print("\n====================================")

    except FileNotFoundError:
        print(f"[!] Error: No se encuentra el archivo {LOG_FILE_PATH}")

if __name__ == "__main__":
    analyze_logs()