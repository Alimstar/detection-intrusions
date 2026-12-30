FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# La commande par defaut est overridee par docker-compose.yml pour
# distinguer le service producteur du service consommateur.
CMD ["python", "consumer_service.py"]
