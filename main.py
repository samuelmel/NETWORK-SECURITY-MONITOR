from database.models import inicializar_banco, listar_alertas, adicionar_lista_negra, marcar_falso_positivo, marcar_falso_positivo_ip
from scanner.host_discovery import descobrir_hosts
from scanner.port_scanner import iniciar_scan, escanear_host
from scanner.packet_sniffer import iniciar_sniffer
from detector.rules import executar_detector


def ver_alertas():
    alertas = listar_alertas()
    if not alertas:
        print("\n[*] Nenhum alerta registrado.")
        return

    print(f"\n{'='*50}")
    print("  ALERTAS")
    print(f"{'='*50}")
    for i, (tipo, descricao, timestamp, ip) in enumerate(alertas, 1):
        if tipo == "FALSO_POSITIVO":
            continue
        print(f"\n[{i}] {tipo}")
        print(f"    Host: {ip or 'N/A'}")
        print(f"    {descricao}")
        print(f"    {timestamp}")
    print(f"\n{'='*50}")

    print("\n[?] O que deseja fazer?")
    print("  [1] Investigar um host")
    print("  [2] Bloquear um host")
    print("  [3] Marcar como falso positivo")
    print("  [0] Voltar")

    acao = input("\n> ").strip()

    match acao:
        case "1":
            # perguntar se quer escanear um ou todos os hosts
            print("[?] Investigar um host específico ou todos?")
            print("  [1] Um")
            print("  [2] Todos")
            escolha = input("\n> ").strip()
            if escolha == "1":
                ip = input("[?] Digite o IP para investigar: ").strip()
                escanear_host(ip)
                resp = input("[?] Marcar alertas desse IP como falso positivo? (s/n) ").strip().lower()
                if resp.startswith("s"):
                    marcar_falso_positivo_ip(ip)
                    print("[+] Alertas marcados como falso positivo.")
            elif escolha == "2":
                ips = {ip for _, _, _, ip in alertas if ip}
                for ip in ips:
                    escanear_host(ip)
                    resp = input(f"[?] Marcar {ip} como falso positivo? (s/n) ").strip().lower()
                    if resp.startswith("s"):
                        marcar_falso_positivo_ip(ip)
                        print(f"[+] Alertas de {ip} marcados.")
            else:
                print("[!] Opção inválida.")
        case "2":
            ip = input("[?] Digite o IP para bloquear: ").strip()
            motivo = input("[?] Motivo: ").strip()
            adicionar_lista_negra(ip, motivo)
            print(f"[+] {ip} adicionado à lista negra.")
        case "3":
            alerta_id = input("[?] Digite o número do alerta: ").strip()
            try:
                marcar_falso_positivo(int(alerta_id))
                print("[+] Alerta marcado como falso positivo.")
            except:
                print("[!] ID inválido.")
        case "0":
            pass

def menu():
    # tabela de callbacks para cada opção
    opcoes = {
        "1": descobrir_hosts,
        "2": iniciar_scan,
        "3": iniciar_sniffer,
        "4": ver_alertas,
        "5": executar_detector,
    }

    while True:
        print("\n╔══════════════════════════════╗")
        print("║      NETWORK MONITOR         ║")
        print("╠══════════════════════════════╣")
        print("║  [1] Descobrir hosts         ║")
        print("║  [2] Escanear portas         ║")
        print("║  [3] Iniciar sniffer         ║")
        print("║  [4] Ver alertas             ║")
        print("║  [5] Executar Detector       ║")
        print("║  [0] Sair                    ║")
        print("╚══════════════════════════════╝")

        opcao = input("\n> ").strip()

        if opcao == "0":
            print("[*] Saindo...")
            break

        acao = opcoes.get(opcao)
        if acao:
            acao()
        else:
            print("[!] Opção inválida.")

if __name__ == "__main__":
    inicializar_banco()
    menu()