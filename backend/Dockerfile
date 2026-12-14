FROM python:3.12-slim
RUN apt-get update && apt-get install -y openssh-client
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app app
CMD ["uvicorn","app.main:app","--host","0.0.0.0","--port","8000"]
