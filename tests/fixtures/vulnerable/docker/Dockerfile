FROM python:latest
ENV API_KEY=abcd1234efgh5678
ARG DB_PASSWORD=supersecret
ADD requirements.txt /app/
ADD https://example.com/tool.sh /usr/local/bin/tool.sh
RUN curl -fsSL https://get.example.com/install.sh | bash
RUN chmod -R 777 /app
EXPOSE 22 8080
CMD ["python", "app.py"]
