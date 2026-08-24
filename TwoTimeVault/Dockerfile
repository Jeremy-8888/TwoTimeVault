FROM python:3.11-slim

RUN pip install --no-cache-dir pycryptodome

WORKDIR /app
COPY dist/server.py .

ENV FLAG="flag{change_me_before_deploying}"

EXPOSE 5000
CMD ["python3", "server.py", "5000"]