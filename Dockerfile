FROM python:3.11-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends libpcap-dev iptables && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY detector.py logger.py alerter.py blocker.py tg_bot.py sniffer.py web.py ./
COPY templates ./templates

CMD ["python", "-u", "sniffer.py"]
