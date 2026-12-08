# Última versión estable de Python (el contenedor no depende del Python del sistema)
FROM python:3.15-slim

# openssh-client: necesario para comprobar los sitios de tipo «ssh»
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --create-home certscan

WORKDIR /app
COPY check_certs.py server.py ./
COPY web ./web

USER certscan
ENV PORT=8080 PYTHONUNBUFFERED=1
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s \
  CMD python -c "import urllib.request,os;urllib.request.urlopen('http://127.0.0.1:%s/certs/api/info'%os.environ['PORT'])"
CMD ["python", "server.py"]
