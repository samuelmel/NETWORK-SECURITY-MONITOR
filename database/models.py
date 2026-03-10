import sqlite3
from datetime import datetime

DB_PATH = "network_monitor.db"

def conectar():
    return sqlite3.connect(DB_PATH)

def inicializar_banco():
    conn = conectar()
    cursor = conn.cursor()

    cursor.executescript("""
    CREATE TABLE IF NOT EXISTS hosts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT NOT NULL UNIQUE,
        mac TEXT,
        hostname TEXT,
        fabricante TEXT,
        status TEXT DEFAULT 'online',
        primeiro_visto TEXT,
        ultimo_visto TEXT
    );

    CREATE TABLE IF NOT EXISTS portas (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        host_id INTEGER NOT NULL,
        porta INTEGER NOT NULL,
        protocolo TEXT DEFAULT 'TCP',
        status TEXT,
        servico TEXT,
        UNIQUE(host_id, porta),
        FOREIGN KEY (host_id) REFERENCES hosts(id)
    );

    CREATE TABLE IF NOT EXISTS alertas (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        host_id INTEGER,
        tipo TEXT NOT NULL,
        descricao TEXT,
        timestamp TEXT,
        FOREIGN KEY (host_id) REFERENCES hosts(id)
    );

    CREATE TABLE IF NOT EXISTS lista_negra (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT NOT NULL UNIQUE,
        motivo TEXT,
        timestamp TEXT
    );
""")

    conn.commit()
    conn.close()
    print("[DB] Banco inicializado com sucesso.")
    
def listar_hosts():
    conn = conectar()
    cursor = conn.cursor()
    cursor.execute("SELECT id, ip, status FROM hosts ORDER BY id")
    hosts = cursor.fetchall()
    conn.close()
    return hosts

def listar_alertas():
    conn = conectar()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT a.tipo, a.descricao, a.timestamp, h.ip
        FROM alertas a
        LEFT JOIN hosts h ON a.host_id = h.id
        ORDER BY a.timestamp DESC
    """)
    alertas = cursor.fetchall()
    conn.close()
    return alertas

def adicionar_lista_negra(ip, motivo):
    conn = conectar()
    cursor = conn.cursor()
    agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute("""
        INSERT INTO lista_negra (ip, motivo, timestamp)
        VALUES (?, ?, ?)
        ON CONFLICT(ip) DO NOTHING
    """, (ip, motivo, agora))

    conn.commit()
    conn.close()

def listar_lista_negra():
    conn = conectar()
    cursor = conn.cursor()
    cursor.execute("SELECT ip, motivo, timestamp FROM lista_negra ORDER BY timestamp DESC")
    resultado = cursor.fetchall()
    conn.close()
    return resultado

def marcar_falso_positivo(alerta_id):
    conn = conectar()
    cursor = conn.cursor()
    cursor.execute("""
        UPDATE alertas SET tipo = 'FALSO_POSITIVO' WHERE id = ?
    """, (alerta_id,))
    conn.commit()
    conn.close()


def marcar_falso_positivo_ip(ip):
    """Marca todos os alertas associados ao IP como falso positivo."""
    conn = conectar()
    cursor = conn.cursor()
    cursor.execute("""
        UPDATE alertas
        SET tipo = 'FALSO_POSITIVO'
        WHERE host_id IN (
            SELECT id FROM hosts WHERE ip = ?
        )
    """, (ip,))
    conn.commit()
    conn.close()