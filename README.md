\# Packet Highway 2D



A real-time network traffic visualization platform built using Python, FastAPI, Scapy, WebSockets, HTML, CSS, and JavaScript.



\## Features



\* Real-time packet capture

\* HTTPS, DNS, SSH, ICMP, TCP, UDP classification

\* Vehicle-based traffic visualization

\* OSI Layer packet details

\* Source/Destination IP analysis

\* Top Talkers dashboard

\* Packets Per Second (PPS)

\* Bandwidth Per Second

\* Security alerts

\* Network path visualization



\## Technologies



\* Python

\* FastAPI

\* Scapy

\* WebSockets

\* HTML

\* CSS

\* JavaScript



\## Project Structure



packet-highway-2d/



├── backend/



│   └── main.py



├── frontend/



│   ├── index.html



│   └── assets/



└── README.md



\## Run Backend



```bash

cd backend

venv\\Scripts\\activate

uvicorn main:app --host 0.0.0.0 --port 8000

```



\## Run Frontend



```bash

cd frontend

python -m http.server 3000

```



Open:



http://localhost:3000



\## Future Enhancements



\* Application detection

\* Geo-IP visualization

\* Palo Alto integration

\* Cisco ACI integration

\* Threat intelligence feeds

\* Historical replay



