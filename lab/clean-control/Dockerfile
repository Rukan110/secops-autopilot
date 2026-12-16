FROM nginx:1.27-alpine
RUN sed -i 's/http {/http {\n    server_tokens off;\n    add_header X-Frame-Options "DENY" always;\n    add_header X-Content-Type-Options "nosniff" always;/' /etc/nginx/nginx.conf
EXPOSE 80
