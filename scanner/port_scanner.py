import socket
from datetime import datetime
from database.models import conectar, listar_hosts

TOP_20_PORTAS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
    443, 445, 1433, 3306, 3389, 5900, 8080, 8443, 49152, 49153
]

SERVICOS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "RPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    1433: "SQL Server",
    3306: "MySQL",
    3389: "RDP",
    5900: "VNC",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    49152: "RPC-Din",
    49153: "RPC-Din"
}

def escanear_porta(ip, porta, timeout=1):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        resultado = s.connect_ex((ip, porta))
        s.close()
        return resultado == 0
    except:
        return False

def salvar_porta(host_id, porta, servico, status):
    conn = conectar()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT OR IGNORE INTO portas (host_id, porta, protocolo, status, servico)
        VALUES (?, ?, 'TCP', ?, ?)
    """, (host_id, porta, status, servico))

    conn.commit()
    conn.close()
    conn = conectar()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO portas (host_id, porta, protocolo, status, servico)
        VALUES (?, ?, 'TCP', ?, ?)
    """, (host_id, porta, status, servico))

    conn.commit()
    conn.close()

def pegar_host_id(ip):
    conn = conectar()
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM hosts WHERE ip = ?", (ip,))
    resultado = cursor.fetchone()
    conn.close()
    return resultado[0] if resultado else None

def escanear_host(ip):
    print(f"\n[*] Escaneando {ip}...")
    print(f"[*] Testando {len(TOP_20_PORTAS)} portas\n")

    host_id = pegar_host_id(ip)
    portas_abertas = []

    for porta in TOP_20_PORTAS:
        print(f"[*] Testando porta {porta}...", end="\r")
        if escanear_porta(ip, porta):
            servico = SERVICOS.get(porta, "Desconhecido")
            portas_abertas.append((porta, servico))
            if host_id:
                salvar_porta(host_id, porta, servico, "aberta")

    print(f"                                        ", end="\r")  # limpa linha do progresso

    if portas_abertas:
        print(f"[+] {ip} — {len(portas_abertas)} porta(s) aberta(s):")
        for porta, servico in portas_abertas:
            print(f"    {porta}/TCP — {servico}")
    else:
        print(f"[-] {ip} — nenhuma porta aberta encontrada.")

    return portas_abertas

def resumo_scan(resultados):
    print("\n" + "="*45)
    print("  RESUMO DO SCAN")
    print("="*45)
    for ip, portas in resultados.items():
        if portas:
            portas_str = ", ".join([f"{p}/{s}" for p, s in portas])
            print(f"\n[+] {ip}")
            print(f"    {portas_str}")
        else:
            print(f"\n[-] {ip} — nenhuma porta aberta")
    print("\n" + "="*45)

def iniciar_scan():
    hosts = listar_hosts()

    if not hosts:
        print("\n[!] Nenhum host encontrado. Execute o discovery primeiro.")
        return

    print("\n[*] Hosts disponíveis:\n")
    for i, (id, ip, status) in enumerate(hosts, 1):
        print(f"  [{i}] {ip} ({status})")
    print(f"  [0] Escanear todos os hosts")

    escolha = input("\n[?] Escolha um host (número): ").strip()

    try:
        if escolha == "0":
            resultados = {}
            for _, ip, _ in hosts:
                resultados[ip] = escanear_host(ip)
            resumo_scan(resultados)
            
        else:
            indice = int(escolha) - 1
            if indice < 0 or indice >= len(hosts):
                print("[!] Opção inválida.")
                return
            ip_escolhido = hosts[indice][1]
            escanear_host(ip_escolhido)
    except ValueError:
        print("[!] Digite apenas o número.")