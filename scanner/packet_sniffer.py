from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime
from database.models import conectar
from detector.rules import PORTAS_PERIGOSAS

PROTOCOLOS = {
    6: "TCP",
    17: "UDP",
    1: "ICMP"
}

# contador de pacotes por IP para detectar possíveis scans
contador_pacotes: dict[str, int] = {}
THRESHOLD_PORT_SCAN = 100

def salvar_pacote(origem, destino, protocolo, porta_orig, porta_dest, tamanho, descricao=None):
    conn = conectar()
    cursor = conn.cursor()
    agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if descricao is None:
        descricao = f"{protocolo} {origem}:{porta_orig} → {destino}:{porta_dest} ({tamanho} bytes)"

    cursor.execute("""
        INSERT INTO alertas (tipo, descricao, timestamp)
        VALUES ('PACOTE', ?, ?)
    """, (descricao, agora))

    conn.commit()
    conn.close()

historico_ips: dict[str, set] = {}
THRESHOLD_PORT_SCAN = 15
JANELA_SEGUNDOS = 5

def processar_pacote(pacote):
    if not pacote.haslayer(IP):
        return

    ip_origem = pacote[IP].src
    ip_destino = pacote[IP].dst
    protocolo = PROTOCOLOS.get(pacote[IP].proto, "???")
    tamanho = len(pacote)
    porta_orig = 0
    porta_dest = 0

    if pacote.haslayer(TCP):
        porta_orig = pacote[TCP].sport
        porta_dest = pacote[TCP].dport
    elif pacote.haslayer(UDP):
        porta_orig = pacote[UDP].sport
        porta_dest = pacote[UDP].dport

    suspeito = False
    descricao = f"{protocolo} {ip_origem}:{porta_orig} → {ip_destino}:{porta_dest} ({tamanho} bytes)"

    # detecção de porta perigosa
    if porta_dest in PORTAS_PERIGOSAS:
        suspeito = True
        descricao += f" (porta perigosa: {PORTAS_PERIGOSAS[porta_dest]})"

    # detecção de port scan — portas únicas por IP numa janela de tempo
    agora = datetime.now()
    if ip_origem not in historico_ips:
        historico_ips[ip_origem] = {"portas": set(), "inicio": agora}

    # reseta janela se passou do tempo
    segundos = (agora - historico_ips[ip_origem]["inicio"]).seconds
    if segundos > JANELA_SEGUNDOS:
        historico_ips[ip_origem] = {"portas": set(), "inicio": agora}

    historico_ips[ip_origem]["portas"].add(porta_dest)
    total_portas = len(historico_ips[ip_origem]["portas"])

    if total_portas >= THRESHOLD_PORT_SCAN:
        suspeito = True
        descricao = f"Possível port scan de {ip_origem} — {total_portas} portas únicas em {segundos}s"
        historico_ips[ip_origem] = {"portas": set(), "inicio": agora}  # reseta

    if not suspeito:
        return

    print(f"[SUSPEITO] {descricao}")
    salvar_pacote(ip_origem, ip_destino, protocolo, porta_orig, porta_dest, tamanho, descricao)

def iniciar_sniffer():
    print("\n[*] Iniciando sniffer...")
    print("[*] Pressione CTRL+C para parar\n")

    try:
        sniff(prn=processar_pacote, store=False)
    except KeyboardInterrupt:
        print("\n[*] Sniffer encerrado.")