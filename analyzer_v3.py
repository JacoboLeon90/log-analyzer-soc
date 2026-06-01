import re
import os
from collections import defaultdict
from datetime import datetime

LOG_FILE_PATH = "access.log"
BLACKLIST_FILE = "firewall_blacklist.txt"

# Formato de la línea del log y formato de fecha que usa Nginx/Apache
LOG_PATTERN = r'(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}).*?\[(?P<time>.*?)\].*?"(?P<method>\w+) (?P<url>\S+).*?" (?P<status>\d{3})'
FECHA_FORMATO = "%d/%b/%Y:%H:%M:%S"

# NUESTRAS REGLAS DE SEGURIDAD (POLÍTICA SOC)
UMBRAL_TIEMPO_SEGUNDOS = 5
UMBRAL_INTENTOS = 3

def ejecutar_mitigacion_ips(ip_atacante, razon):
    """Registra la IP en el firewall simulado si no estaba ya bloqueada."""
    if os.path.exists(BLACKLIST_FILE):
        with open(BLACKLIST_FILE, "r", encoding="utf-8") as f:
            if ip_atacante in f.read():
                return

    with open(BLACKLIST_FILE, "a", encoding="utf-8") as f:
        f.write(f"{ip_atacante}\n")

    print(f"\n🛡️  [IPS - BLOQUEO ACTIVO] -> IP {ip_atacante} mitigada.")
    print(f"    [-] Razón: {razon}")
    print(f"    [✓] Añadida permanentemente a {BLACKLIST_FILE}")


def analyze_logs_with_time():
    # Diccionario para contar los fallos de fuerza bruta
    fuerza_bruta_contador = defaultdict(int)
    
    # Diccionario para recordar el momento exacto del ÚLTIMO fallo de cada IP
    ultimo_tiempo_registro = {}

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
                tiempo_str = datos["time"]

                # Regla de Fuerza Bruta en /login
                if url == "/login" and status == "401":
                    # 1. Convertimos el texto del log en un objeto datetime almacenable
                    tiempo_actual = datetime.strptime(tiempo_str, FECHA_FORMATO)

                    # 2. Si es el primer fallo de esta IP, simplemente guardamos su hora
                    if ip not in ultimo_tiempo_registro:
                        ultimo_tiempo_registro[ip] = tiempo_actual
                        fuerza_bruta_contador[ip] = 1
                        continue

                    # 3. Si ya había fallado antes, calculamos cuántos segundos han pasado
                    tiempo_anterior = ultimo_tiempo_registro[ip]
                    segundos_transcurridos = (tiempo_actual - tiempo_anterior).total_seconds()

                    # 4. Evaluamos el factor tiempo (La ventana de seguridad)
                    if segundos_transcurridos <= UMBRAL_TIEMPO_SEGUNDOS:
                        # Ha fallado muy rápido: sumamos intento sospechoso
                        fuerza_bruta_contador[ip] += 1
                        print(f"[i] Sospecha en {ip}: {fuerza_bruta_contador[ip]} fallos seguidos en {segundos_transcurridos}s.")
                    else:
                        # Ha pasado mucho tiempo: asumimos error humano, reseteamos contador
                        fuerza_bruta_contador[ip] = 1
                        print(f"[i] Reset en {ip}: Falló tras {segundos_transcurridos}s (Posible humano).")

                    # 5. Actualizamos la marca de tiempo para la siguiente línea del log
                    ultimo_tiempo_registro[ip] = tiempo_actual

                    # 6. Si cruza el límite de intentos dentro del tiempo, disparamos el IPS
                    if fuerza_bruta_contador[ip] >= UMBRAL_INTENTOS:
                        razon_alerta = f"Fuerza Bruta ráfaga ({UMBRAL_INTENTOS} fallos en menos de {UMBRAL_TIEMPO_SEGUNDOS}s)"
                        ejecutar_mitigacion_ips(ip, razon_alerta)

    except FileNotFoundError:
        print(f"[!] Error: No se encuentra el archivo {LOG_FILE_PATH}")

if __name__ == "__main__":
    print("=== 🛡️  INICIANDO ANALIZADOR CORRELACIONAL SOC (TIEMPO REAL) ===")
    
    # Borramos la lista negra anterior para probar el escenario limpio
    if os.path.exists(BLACKLIST_FILE):
        os.remove(BLACKLIST_FILE)
        
    analyze_logs_with_time()
    print("\n================================================================")