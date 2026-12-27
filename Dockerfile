FROM python:3.12-slim
WORKDIR /app
COPY . .
ENV DB_PATH=/data/dockhub.db TRUST_PROXY=1
EXPOSE 8000
CMD ["python","server.py"]
