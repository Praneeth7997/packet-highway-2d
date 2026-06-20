from fastapi import FastAPI, WebSocket
from fastapi.middleware.cors import CORSMiddleware
from scapy.all import sniff, IP, TCP, UDP, ICMP, Ether
import asyncio, json, threading

app = FastAPI()
clients = []
main_loop = None

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

def classify_packet(pkt):
    if IP not in pkt:
        return None

    protocol = "OTHER"
    sport = dport = tcp_flags = None

    if TCP in pkt:
        sport = pkt[TCP].sport
        dport = pkt[TCP].dport
        tcp_flags = str(pkt[TCP].flags)

        if 443 in [sport, dport]:
            protocol = "HTTPS"
        elif 80 in [sport, dport]:
            protocol = "HTTP"
        elif 22 in [sport, dport]:
            protocol = "SSH"
        else:
            protocol = "TCP"

    elif UDP in pkt:
        sport = pkt[UDP].sport
        dport = pkt[UDP].dport
        protocol = "DNS" if 53 in [sport, dport] else "UDP"

    elif ICMP in pkt:
        protocol = "ICMP"

    return {
        "src": pkt[IP].src,
        "dst": pkt[IP].dst,
        "protocol": protocol,
        "size": len(pkt),
        "ttl": pkt[IP].ttl,
        "sport": sport,
        "dport": dport,
        "tcp_flags": tcp_flags,
        "src_mac": pkt[Ether].src if Ether in pkt else "N/A",
        "dst_mac": pkt[Ether].dst if Ether in pkt else "N/A"
    }

async def send_to_clients(message):
    for client in clients.copy():
        try:
            await client.send_text(message)
        except:
            clients.remove(client)

def packet_handler(pkt):
    data = classify_packet(pkt)
    if data and main_loop:
        asyncio.run_coroutine_threadsafe(
            send_to_clients(json.dumps(data)),
            main_loop
        )

def start_sniffer():
    sniff(prn=packet_handler, store=False)

@app.on_event("startup")
async def startup_event():
    global main_loop
    main_loop = asyncio.get_running_loop()
    threading.Thread(target=start_sniffer, daemon=True).start()

@app.get("/")
def health_check():
    return {"status": "Packet Highway backend running"}

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    clients.append(websocket)

    try:
        while True:
            await websocket.receive_text()
    except:
        if websocket in clients:
            clients.remove(websocket)