from database.models import conectar
from datetime import datetime

PORTAS_PERIGOSAS = {
    21: "FTP — transfere arquivos sem criptografia",
    23: "Telnet — acesso remoto sem criptografia",
    110: "POP3 — email sem criptografia",
    143: "IMAP — email sem criptografia",
}

def salvar_alerta(tipo, descricao, host_id=None):
    conn = conectar()
    cursor = conn.cursor()
    agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute("""
        SELECT id FROM alertas
        WHERE tipo = ? AND descricao = ?
                   """, (tipo, descricao))

    if cursor.fetchone() is None:
        cursor.execute("""
            INSERT INTO alertas (host_id, tipo, descricao, timestamp)
            VALUES (?, ?, ?, ?)
        """, (host_id, tipo, descricao, agora))
        conn.commit()

    conn.close()

def detectar_portas_perigosas():
    print("\n[*] Verificando portas perigosas...")
    conn = conectar()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT h.id, h.ip, p.porta
        FROM portas p
        JOIN hosts h ON p.host_id = h.id
        WHERE p.status = 'aberta'
    """)

    resultados = cursor.fetchall()
    conn.close()

    alertas = 0
    for host_id, ip, porta in resultados:
        if porta in PORTAS_PERIGOSAS:
            descricao = f"{ip} tem porta {porta} aberta — {PORTAS_PERIGOSAS[porta]}"
            print(f"[!] ALERTA: {descricao}")
            salvar_alerta("PORTA_PERIGOSA", descricao, host_id)
            alertas += 1

    if alertas == 0:
        print("[*] Nenhuma porta perigosa encontrada.")

def detectar_hosts_novos():
    print("\n[*] Verificando hosts novos...")
    conn = conectar()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT id, ip, primeiro_visto
        FROM hosts
        WHERE primeiro_visto = ultimo_visto
    """)

    hosts = cursor.fetchall()
    conn.close()

    alertas = 0
    for host_id, ip, primeiro_visto in hosts:
        descricao = f"Host novo detectado: {ip} — visto pela primeira vez em {primeiro_visto}"
        print(f"[!] ALERTA: {descricao}")
        salvar_alerta("HOST_NOVO", descricao, host_id)
        alertas += 1

    if alertas == 0:
        print("[*] Nenhum host novo detectado.")

def detectar_port_scan():
    print("\n[*] Verificando port scans...")
    conn = conectar()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT descricao FROM alertas
        WHERE tipo = 'PACOTE'
    """)

    pacotes = cursor.fetchall()
    conn.close()

    contagem = {}
    for (descricao,) in pacotes:
        ip_origem = descricao.split(" ")[1].split(":")[0]
        contagem[ip_origem] = contagem.get(ip_origem, 0) + 1

    alertas = 0
    for ip, total in contagem.items():
        if total > 100:
            descricao = f"Possível port scan de {ip} — {total} pacotes registrados"
            print(f"[!] ALERTA: {descricao}")
            salvar_alerta("PORT_SCAN", descricao)
            alertas += 1

    if alertas == 0:
        print("[*] Nenhum port scan detectado.")

def executar_detector():
    print("\n[*] Iniciando detector de ameaças...")
    detectar_portas_perigosas()
    detectar_hosts_novos()
    detectar_port_scan()
    print("\n[*] Análise concluída.")