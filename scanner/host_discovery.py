import subprocess
import socket
import urllib.request   
import time
from database.models import conectar
from datetime import datetime

try:
    from scapy.all import ARP, Ether, srp
    SCAPY_DISPONIVEL = True
except ImportError:
    SCAPY_DISPONIVEL = False

def pegar_ip_local():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    finally:
        s.close()
    return ip

def pegar_range(ip):
    partes = ip.rsplit(".", 1)
    return partes[0]

def ping(ip):
    resultado = subprocess.run(
        ["ping", "-n", "1", "-w", "500", ip],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL
    )
    return resultado.returncode == 0

def pegar_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except:
        return "Desconhecido"

def pegar_mac(ip):
    if not SCAPY_DISPONIVEL:
        return "Desconhecido"
    try:
        arp = ARP(pdst=ip)
        ether = Ether(dst="ff:ff:ff:ff:ff:ff")
        pacote = ether / arp
        resultado = srp(pacote, timeout=1, verbose=False)[0]
        if resultado:
            return resultado[0][1].hwsrc
        return "Desconhecido"
    except:
        return "Desconhecido"

def pegar_vendor(mac):
    if mac == "Desconhecido":
        return "Desconhecido"
    try:
        url = f"https://api.macvendors.com/{mac}"
        req = urllib.request.urlopen(url, timeout=3)
        fabricante = req.read().decode("utf-8")
        time.sleep(1)  # limite da API gratuita: 1 request por segundo
        return fabricante
    except:
        return "Desconhecido"

def salvar_host(ip, mac, hostname, vendor):
    conn = conectar()
    cursor = conn.cursor()
    agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute("""
        INSERT INTO hosts (ip, mac, hostname, fabricante, status, primeiro_visto, ultimo_visto)
        VALUES (?, ?, ?, ?, 'online', ?, ?)
        ON CONFLICT(ip) DO UPDATE SET
            mac = ?,
            hostname = ?,
            fabricante = ?,
            status = 'online',
            ultimo_visto = ?
    """, (ip, mac, hostname, vendor, agora, agora, mac, hostname, vendor, agora))

    conn.commit()
    conn.close()

def descobrir_hosts():
    ip_local = pegar_ip_local()
    range_rede = pegar_range(ip_local)

    print(f"\n[*] IP local: {ip_local}")
    print(f"[*] Escaneando rede: {range_rede}.0/24")
    print("[*] Isso pode levar alguns segundos...\n")

    hosts_encontrados = []

    for i in range(1, 255):
        ip = f"{range_rede}.{i}"
        print(f"[*] Testando {ip}...", end="\r")
        if ping(ip):
            hostname = pegar_hostname(ip)
            mac = pegar_mac(ip)
            fabricante = pegar_vendor(mac)
            print(f"[+] {ip} | {mac} | {fabricante} | {hostname}          ")
            salvar_host(ip, mac, hostname, fabricante)
            hosts_encontrados.append(ip)

    print(f"\n[*] Scan finalizado. {len(hosts_encontrados)} host(s) encontrado(s).")
    return hosts_encontrados