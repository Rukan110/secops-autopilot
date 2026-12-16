FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y python3 nginx openssh-server redis-server rsyslog iptables iproute2 curl openssl && rm -rf /var/lib/apt/lists/*
RUN groupadd -g 1050 secops
RUN mkdir -p /etc/nginx/ssl && openssl req -x509 -nodes -days 365 -newkey rsa:2048 -keyout /etc/nginx/ssl/lab.key -out /etc/nginx/ssl/lab.crt -subj "/CN=vulnerable-target.lab"
RUN mkdir -p /var/run/sshd && echo 'root:LabWeakPass123' | chpasswd && sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config && sed -i 's/#PasswordAuthentication yes/PasswordAuthentication yes/' /etc/ssh/sshd_config
COPY nginx.conf /etc/nginx/nginx.conf
RUN mkdir -p /var/www/html/.git && printf "DB_PASSWORD=ProdSuperSecret9988!\nSTRIPE_KEY=sk_live_51LabFakeSecretKey12345\n" > /var/www/html/.env && printf "[core]\n\trepositoryformatversion = 0\n" > /var/www/html/.git/config && echo 'const API_TOKEN = "ghp_FakeLabToken9876543210abcdef";' > /var/www/html/app.js
RUN sed -i 's/^bind 127.0.0.1.*/bind 0.0.0.0/' /etc/redis/redis.conf && sed -i 's/^protected-mode yes/protected-mode no/' /etc/redis/redis.conf
RUN echo 'auth,authpriv.* /shared/logs/auth.log' > /etc/rsyslog.d/50-secops.conf
COPY apply_agent.py /opt/secops/apply_agent.py
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 22 80 443 6379
CMD ["/entrypoint.sh"]
